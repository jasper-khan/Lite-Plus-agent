use std::collections::HashMap;
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use tempfile::TempDir;

use lite_plus_agent::cmd::flags::{self, Config};
use lite_plus_agent::protocol::v2;
use lite_plus_agent::server::decode_output::decode_command_output;
#[cfg(unix)]
use lite_plus_agent::server::mcp::{accept_mcp_exec, execute_mcp_exec};
use lite_plus_agent::server::mcp::{
    accept_mcp_file, cancel_mcp_operation, execute_mcp_file, expire_mcp_lease,
    mcp_lease_deadline_for_test, mcp_run_exists_for_test, parse_mcp_deadline, register_mcp_run,
    renew_mcp_lease_at, reset_mcp_state_for_test, revoke_mcp_lease, unregister_mcp_run,
    LimitedWriter,
};
use lite_plus_agent::server::task::{
    finish_task, new_task, recover_interrupted_tasks_with_uploader,
    set_finish_persist_config_for_test, set_recover_config_for_test, set_task_log,
    set_upload_task_result_hook_for_test, start_task_recovery_with_cancel, stop_task_recovery,
};
use lite_plus_agent::server::websocket::{
    mark_v2_event_seen, process_v2_event, reset_seen_events_for_test,
};
use lite_plus_agent::tasklog::{self, TaskLogError};
use lite_plus_agent::terminal::file_frame::{
    encode_download_frame, encode_upload_frame, is_file_frame, parse_download_frame,
    parse_upload_frame,
};
use lite_plus_agent::terminal::file_manager::{
    base64_decode, base64_encode, copy_path, hex_lower, FileManager, FileRequest,
    FileResponseWriter, Sha256, MAX_FILE_TRANSFER_SIZE,
};
use lite_plus_agent::terminal::mcp_file::{close_mcp_file_session, execute_mcp_file_for_lease};
use lite_plus_agent::terminal::shell_plan::{
    motd_shell_command_args, motd_shell_prelude_for, select_terminal_shell, shell_from_passwd,
    windows_terminal_command_line, MOTD_PRELUDE_PREFIX,
};
use lite_plus_agent::terminal::{
    filesystem_roots, ignore_remote_keepalive_write_error, CancelToken, RemoteOutputQueue,
    REMOTE_OUTPUT_QUEUE_SIZE, REMOTE_PONG_WRITE_TIMEOUT,
};

fn global_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct RecordingWriter {
    messages: Mutex<Vec<Value>>,
    binary: Mutex<Vec<Vec<u8>>>,
    allow_binary: bool,
}

impl RecordingWriter {
    fn new(allow_binary: bool) -> Arc<Self> {
        Arc::new(Self {
            messages: Mutex::new(Vec::new()),
            binary: Mutex::new(Vec::new()),
            allow_binary,
        })
    }

    fn last(&self) -> Value {
        self.messages
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("expected a file manager response")
    }

    fn count(&self) -> usize {
        self.messages.lock().unwrap().len()
    }

    fn messages(&self) -> Vec<Value> {
        self.messages.lock().unwrap().clone()
    }

    fn binary_frames(&self) -> Vec<Vec<u8>> {
        self.binary.lock().unwrap().clone()
    }
}

impl FileResponseWriter for RecordingWriter {
    fn write_json(&self, value: Value) -> Result<(), String> {
        self.messages.lock().unwrap().push(value);
        Ok(())
    }

    fn write_binary(&self, data: Vec<u8>) -> Result<(), String> {
        self.binary.lock().unwrap().push(data);
        Ok(())
    }

    fn supports_binary(&self) -> bool {
        self.allow_binary
    }
}

fn upload_id_from(resp: &Value) -> String {
    resp.get("data")
        .and_then(|d| d.get("upload_id"))
        .and_then(|v| v.as_str())
        .expect("upload_id in response")
        .to_string()
}

// ---------- 1. tasklog tests ----------

#[test]
fn tasklog_idempotency_restart_interrupted_and_ack() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join(tasklog::DEFAULT_FILE_NAME);

    let first = tasklog::open(path.clone()).unwrap();
    let started = first.begin("t-crash").unwrap();
    assert_eq!(started.state, tasklog::STATE_STARTED);
    assert!(!started.acked);

    first.begin("t-done-unacked").unwrap();
    first.finish("t-done-unacked", "ok output", 0).unwrap();

    first.begin("t-done-acked").unwrap();
    first.finish("t-done-acked", "done", 0).unwrap();
    first.ack("t-done-acked").unwrap();

    let reopened = tasklog::open(path.clone()).unwrap();
    let interrupted = reopened.interrupted();
    assert_eq!(interrupted.len(), 1);
    assert_eq!(interrupted[0].task_id, "t-crash");
    assert_eq!(interrupted[0].state, tasklog::STATE_INTERRUPTED);
    assert_eq!(interrupted[0].summary, "execution status unknown");
    assert_eq!(interrupted[0].exit_code, -1);

    let pending = reopened.pending_reports();
    assert_eq!(pending.len(), 2);

    // Reopening again without dirty changes should keep file unchanged.
    let mtime_before = fs::metadata(&path).unwrap().modified().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let reopened2 = tasklog::open(path.clone()).unwrap();
    let mtime_after = fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(mtime_before, mtime_after);

    // Acking persists across reopen.
    reopened2.ack("t-crash").unwrap();
    let reopened3 = tasklog::open(path).unwrap();
    assert!(reopened3.interrupted().is_empty());
    assert_eq!(reopened3.pending_reports().len(), 1);
}

#[test]
fn tasklog_concurrent_begin_and_rollback_and_limits() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join(tasklog::DEFAULT_FILE_NAME);
    let log = tasklog::open(path).unwrap();

    let wins = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let log = log.clone();
        let wins = Arc::clone(&wins);
        handles.push(std::thread::spawn(move || {
            if log.begin("race-task").is_ok() {
                wins.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(wins.load(Ordering::SeqCst), 1);

    // Save failure rollback on begin/finish/ack
    log.fail_next_save("disk full");
    let (_, err) = log.begin("fail-begin").unwrap_err();
    assert!(matches!(err, TaskLogError::Io(_)));
    assert!(log.lookup("fail-begin").is_none());

    log.fail_next_save("disk full");
    assert!(log.finish("race-task", "out", 0).is_err());
    assert_eq!(
        log.lookup("race-task").unwrap().state,
        tasklog::STATE_STARTED
    );

    log.finish("race-task", "out", 0).unwrap();
    log.fail_next_save("disk full");
    assert!(log.ack("race-task").is_err());
    assert!(!log.lookup("race-task").unwrap().acked);

    // Capacity 1 protects unacked finished entry -> LogFull
    log.set_limits_for_test(Duration::from_secs(3600), 1);
    let (_, full_err) = log.begin("overflow").unwrap_err();
    assert_eq!(full_err, TaskLogError::LogFull);

    // Once acked, old entry can be evicted to make room.
    log.ack("race-task").unwrap();
    log.begin("evicted-ok").unwrap();
    assert!(log.lookup("race-task").is_none());
    assert!(log.lookup("evicted-ok").is_some());

    // UTF-8 boundary summary truncation
    let big = "中".repeat(30_000); // 90,000 bytes > 64KiB
    let truncated = tasklog::truncate_summary(&big);
    assert!(truncated.ends_with("\n[truncated]"));
    assert!(truncated.len() <= (64 << 10) + "\n[truncated]".len());
}

// ---------- 2. decode_output tests ----------

#[test]
fn decode_output_utf8_bom_utf16le_and_gb18030() {
    assert_eq!(decode_command_output(b"hello world"), "hello world");
    assert_eq!(
        decode_command_output(&[0xEF, 0xBB, 0xBF, b'h', b'i']),
        "hi"
    );
    // UTF-16LE with BOM ("OK")
    assert_eq!(
        decode_command_output(&[0xFF, 0xFE, b'O', 0, b'K', 0]),
        "OK"
    );
    // GB18030 bytes for "以太网适配器"
    let gb18030_bytes: &[u8] = &[
        0xD2, 0xD4, 0xCC, 0xAB, 0xCD, 0xF8, 0xCA, 0xCA, 0xC5, 0xE4, 0xC6, 0xF7,
    ];
    #[cfg(any(windows, all(target_os = "linux", target_env = "gnu")))]
    assert_eq!(decode_command_output(gb18030_bytes), "以太网适配器");
    #[cfg(not(any(windows, all(target_os = "linux", target_env = "gnu"))))]
    assert!(!decode_command_output(gb18030_bytes).is_empty());
}

// ---------- 3. server/task tests ----------

#[tokio::test]
async fn task_accept_begin_failure_dup_and_log_full() {
    let _guard = global_test_lock().lock().await;
    reset_seen_events_for_test();
    let dir = TempDir::new().unwrap();
    let store = tasklog::open(dir.path().join(tasklog::DEFAULT_FILE_NAME)).unwrap();
    set_task_log(Some(store.clone()));
    set_upload_task_result_hook_for_test(Some(Arc::new(|_, _, _, _, _| true)));

    // 1. Begin persist failure does not run or ACK, and forgets seen event
    store.fail_next_save("disk full");
    let marker = dir.path().join("ran.txt");
    let params = json!({
        "task_id": "task-begin-fail",
        "command": format!("echo ran > {}", marker.display()),
    });
    let acked = process_v2_event(None, v2::METHOD_AGENT_EXEC, Some(&params), "event-begin-fail").await;
    assert!(!acked, "Begin persist failure must not ACK");
    assert!(!marker.exists(), "command must not run after Begin failure");
    assert!(
        mark_v2_event_seen("event-begin-fail"),
        "failed Begin must forget in-memory seen event"
    );

    // 2. Duplicate finished task_id ACKs without rerunning
    store.begin("task-once").unwrap();
    store.finish("task-once", "done", 0).unwrap();
    store.ack("task-once").unwrap();
    let params_dup = json!({
        "task_id": "task-once",
        "command": format!("echo ran > {}", marker.display()),
    });
    let acked_dup = process_v2_event(None, v2::METHOD_AGENT_EXEC, Some(&params_dup), "event-dup").await;
    assert!(acked_dup);
    assert!(!marker.exists());

    // 3. LogFull does not ACK and forgets event
    store.begin("task-keep").unwrap();
    store.set_limits_for_test(Duration::from_secs(3600), 1);
    let params_full = json!({
        "task_id": "task-log-full",
        "command": "hostname",
    });
    let acked_full =
        process_v2_event(None, v2::METHOD_AGENT_EXEC, Some(&params_full), "event-full").await;
    assert!(!acked_full);
    assert!(mark_v2_event_seen("event-full"));

    set_task_log(None);
    set_upload_task_result_hook_for_test(None);
}

#[tokio::test]
async fn task_finish_uploads_when_persist_fails_and_retransmits_unacked() {
    let _guard = global_test_lock().lock().await;
    let dir = TempDir::new().unwrap();
    let path = dir.path().join(tasklog::DEFAULT_FILE_NAME);
    let store = tasklog::open(path.clone()).unwrap();
    set_task_log(Some(store.clone()));
    set_finish_persist_config_for_test(1, Some(Arc::new(|_| Duration::ZERO)));

    let recorded: Arc<Mutex<Vec<(String, String, i32, String)>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let rec = Arc::clone(&recorded);
        set_upload_task_result_hook_for_test(Some(Arc::new(move |id, res, code, _, status| {
            rec.lock().unwrap().push((
                id.to_string(),
                res.to_string(),
                code,
                status.to_string(),
            ));
            true
        })));
    }

    // Finish persists fail -> STILL uploads finished result, leaves started+unacked
    store.begin("task-finish").unwrap();
    store.fail_next_save("disk full");
    finish_task("task-finish", "hello", 0).await;
    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].1, "hello");
        assert_eq!(recs[0].3, v2::TASK_RESULT_STATUS_FINISHED);
    }
    let entry = store.lookup("task-finish").unwrap();
    assert_eq!(entry.state, tasklog::STATE_STARTED);
    assert!(!entry.acked);

    // Already started task does not upload on duplicate new_task
    recorded.lock().unwrap().clear();
    new_task("task-finish".to_string(), "hostname".to_string()).await;
    assert!(recorded.lock().unwrap().is_empty());

    // Finished unacked task retransmits original result and acks
    store.begin("task-retry").unwrap();
    store.finish("task-retry", "original result", 7).unwrap();
    new_task("task-retry".to_string(), "hostname".to_string()).await;
    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].1, "original result");
        assert_eq!(recs[0].2, 7);
    }
    assert!(store.lookup("task-retry").unwrap().acked);

    // Finished acked task is silently ignored
    recorded.lock().unwrap().clear();
    new_task("task-retry".to_string(), "hostname".to_string()).await;
    assert!(recorded.lock().unwrap().is_empty());

    // Interrupted unacked task uploads "execution status unknown" and acks
    let reopened = tasklog::open(path).unwrap();
    set_task_log(Some(reopened.clone()));
    new_task("task-finish".to_string(), "echo should-not-run".to_string()).await;
    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].1, "execution status unknown");
        assert_eq!(recs[0].3, v2::TASK_RESULT_STATUS_INTERRUPTED);
    }
    assert!(reopened.lookup("task-finish").unwrap().acked);

    set_finish_persist_config_for_test(5, None);
    set_task_log(None);
    set_upload_task_result_hook_for_test(None);
}

#[tokio::test]
async fn task_recovery_bounds_workers_and_waits_for_token() {
    let _guard = global_test_lock().lock().await;
    stop_task_recovery();

    let dir = TempDir::new().unwrap();
    let path = dir.path().join(tasklog::DEFAULT_FILE_NAME);
    {
        let first = tasklog::open(path.clone()).unwrap();
        for i in 0..8 {
            first.begin(&format!("task-rec-{i}")).unwrap();
        }
    }
    let store = tasklog::open(path.clone()).unwrap();
    let current = Arc::new(AtomicI32::new(0));
    let max_seen = Arc::new(AtomicI32::new(0));
    let uploads = Arc::new(AtomicI32::new(0));
    {
        let current = Arc::clone(&current);
        let max_seen = Arc::clone(&max_seen);
        let uploads = Arc::clone(&uploads);
        recover_interrupted_tasks_with_uploader(
            &store,
            Arc::new(move |_, _, _, _, _| {
                let n = current.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(n, Ordering::SeqCst);
                uploads.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(30));
                current.fetch_sub(1, Ordering::SeqCst);
                true
            }),
        )
        .await;
    }
    assert!(max_seen.load(Ordering::SeqCst) <= 4);
    assert_eq!(uploads.load(Ordering::SeqCst), 8);
    assert!(store.interrupted().is_empty());

    // Now test SetTaskLog does NOT start recovery before token is ready
    let path2 = dir.path().join("wait-token.json");
    {
        let first = tasklog::open(path2.clone()).unwrap();
        first.begin("task-wait").unwrap();
    }
    let store2 = tasklog::open(path2).unwrap();
    let orig_cfg = flags::global();
    let mut cfg = orig_cfg.clone();
    cfg.token = String::new();
    cfg.reconnect_interval = 0;
    flags::set_global(cfg.clone());
    set_recover_config_for_test(4, Duration::from_millis(20));

    let token_uploads = Arc::new(AtomicI32::new(0));
    {
        let u = Arc::clone(&token_uploads);
        set_upload_task_result_hook_for_test(Some(Arc::new(move |_, _, _, _, _| {
            u.fetch_add(1, Ordering::SeqCst);
            true
        })));
    }
    set_task_log(Some(store2.clone()));
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        token_uploads.load(Ordering::SeqCst),
        0,
        "set_task_log must not start recovery"
    );

    let cancel = CancelToken::new();
    start_task_recovery_with_cancel(cancel.clone());
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        token_uploads.load(Ordering::SeqCst),
        0,
        "recovery must wait while token is empty"
    );

    cfg.token = "ready-token".to_string();
    flags::set_global(cfg);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if store2.lookup("task-wait").is_some_and(|e| e.acked) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        store2.lookup("task-wait").is_some_and(|e| e.acked),
        "recovery did not resume and ack after token was set"
    );

    cancel.cancel();
    stop_task_recovery();
    set_recover_config_for_test(4, Duration::from_secs(1));
    set_task_log(None);
    set_upload_task_result_hook_for_test(None);
    flags::set_global(orig_cfg);
}

// ---------- 4. server/mcp tests ----------

#[tokio::test]
async fn mcp_deadlines_limited_writer_renew_revoke_and_cancel() {
    let _guard = global_test_lock().lock().await;
    reset_mcp_state_for_test();
    let orig_cfg = flags::global();
    let mut cfg = Config::default();
    cfg.remote_control_enabled = true;
    flags::set_global(cfg);
    set_task_log(None);

    let recorded: Arc<Mutex<Vec<(String, String, i32)>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let rec = Arc::clone(&recorded);
        set_upload_task_result_hook_for_test(Some(Arc::new(move |id, res, code, _, _| {
            rec.lock()
                .unwrap()
                .push((id.to_string(), res.to_string(), code));
            true
        })));
    }

    // parse_mcp_deadline picks earliest
    let t1 = (Utc::now() + chrono::Duration::seconds(15)).to_rfc3339();
    let t2 = (Utc::now() + chrono::Duration::minutes(30)).to_rfc3339();
    let earliest = parse_mcp_deadline(&[&t2, &t1]).unwrap();
    let want = DateTime::parse_from_rfc3339(&t1).unwrap().with_timezone(&Utc);
    assert_eq!(earliest, want);

    // LimitedWriter drains all bytes and appends \n[truncated] cleanly at UTF-8 boundary
    let mut lw = LimitedWriter::new(8);
    let n = lw.write(b"abcdefghijklmnop").unwrap();
    assert_eq!(n, 16);
    let out = String::from_utf8(lw.bytes()).unwrap();
    assert_eq!(out, "abcdefgh\n[truncated]");

    // Renew extends hold deadline
    let c_renew = CancelToken::new();
    register_mcp_run(
        "op_renew",
        "ls_renew",
        c_renew,
        Some(Utc::now() + chrono::Duration::minutes(1)),
    );
    let later = Utc::now() + chrono::Duration::minutes(2);
    renew_mcp_lease_at("ls_renew", Some(later));
    let held = mcp_lease_deadline_for_test("ls_renew").unwrap();
    assert!(held >= later - chrono::Duration::seconds(1));
    unregister_mcp_run("op_renew");
    expire_mcp_lease("ls_renew");

    // Revoke cancels active run and rejects later register & accept_mcp_file
    let c_rev = CancelToken::new();
    register_mcp_run(
        "op_revoke",
        "ls_revoke",
        c_rev.clone(),
        Some(Utc::now() + chrono::Duration::minutes(1)),
    );
    revoke_mcp_lease("ls_revoke");
    assert!(c_rev.is_cancelled());
    unregister_mcp_run("op_revoke");

    let c_late = CancelToken::new();
    register_mcp_run(
        "op_late",
        "ls_revoke",
        c_late.clone(),
        Some(Utc::now() + chrono::Duration::hours(1)),
    );
    assert!(!mcp_run_exists_for_test("op_late"));
    assert!(c_late.is_cancelled());

    let (run, ack) = accept_mcp_file(&v2::MCPFileParams {
        task_id: "op_late_file".to_string(),
        lease_id: "ls_revoke".to_string(),
        request: json!({"type":"file.write","id":"w","path":"/tmp/x","content":"x"}),
        ..Default::default()
    })
    .await;
    assert!(!run && ack);

    // Cancel before register cancels later register
    assert!(cancel_mcp_operation("op_cancel_first"));
    let c_pre = CancelToken::new();
    register_mcp_run(
        "op_cancel_first",
        "ls_cancel_first",
        c_pre.clone(),
        Some(Utc::now() + chrono::Duration::hours(1)),
    );
    assert!(!mcp_run_exists_for_test("op_cancel_first"));
    assert!(c_pre.is_cancelled());

    // End-to-end execute_mcp_file (write + read)
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("mcp.txt");
    recorded.lock().unwrap().clear();
    let write_params = v2::MCPFileParams {
        task_id: "mcp-file-w".to_string(),
        lease_id: "lease-e2e".to_string(),
        request: json!({
            "type": "file.write",
            "id": "req-w",
            "path": target.to_string_lossy(),
            "content": "hello-mcp",
            "overwrite": true
        }),
        ..Default::default()
    };
    let (run, ack) = accept_mcp_file(&write_params).await;
    assert!(run && ack);
    execute_mcp_file(write_params).await;
    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].2, 0);
        let parsed: Value = serde_json::from_str(&recs[0].1).unwrap();
        assert_eq!(parsed["ok"], json!(true));
    }
    assert_eq!(fs::read_to_string(&target).unwrap(), "hello-mcp");
    close_mcp_file_session("lease-e2e");

    reset_mcp_state_for_test();
    set_upload_task_result_hook_for_test(None);
    flags::set_global(orig_cfg);
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_exec_runs_with_cwd_and_cancel_kills_process_group() {
    let _guard = global_test_lock().lock().await;
    reset_mcp_state_for_test();
    let orig_cfg = flags::global();
    let mut cfg = Config::default();
    cfg.remote_control_enabled = true;
    flags::set_global(cfg);
    set_task_log(None);

    let recorded: Arc<Mutex<Vec<(String, String, i32)>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let rec = Arc::clone(&recorded);
        set_upload_task_result_hook_for_test(Some(Arc::new(move |id, res, code, _, _| {
            rec.lock()
                .unwrap()
                .push((id.to_string(), res.to_string(), code));
            true
        })));
    }

    let dir = TempDir::new().unwrap();
    let params = v2::MCPExecParams {
        task_id: "mcp-pwd".to_string(),
        lease_id: "lease-exec".to_string(),
        command: "pwd".to_string(),
        cwd: dir.path().to_string_lossy().into_owned(),
        ..Default::default()
    };
    let (run, ack) = accept_mcp_exec(&params).await;
    assert!(run && ack);
    execute_mcp_exec(params).await;
    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].2, 0);
        let canonical = fs::canonicalize(dir.path()).unwrap();
        assert_eq!(recs[0].1.trim(), canonical.to_string_lossy());
    }

    // Spawn a long-running command and cancel it mid-flight
    recorded.lock().unwrap().clear();
    let sleep_params = v2::MCPExecParams {
        task_id: "mcp-sleep".to_string(),
        lease_id: "lease-exec".to_string(),
        command: "sleep 30".to_string(),
        ..Default::default()
    };
    let exec_handle = tokio::spawn(execute_mcp_exec(sleep_params));
    tokio::time::sleep(Duration::from_millis(120)).await;
    let started = Instant::now();
    assert!(cancel_mcp_operation("mcp-sleep"));
    exec_handle.await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "cancel took too long: {:?}",
        started.elapsed()
    );
    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].1, "cancelled");
        assert_eq!(recs[0].2, 130);
    }

    reset_mcp_state_for_test();
    set_upload_task_result_hook_for_test(None);
    flags::set_global(orig_cfg);
}

// ---------- 5. terminal unit tests (shell_plan, keepalive, file_frame, sha256/b64) ----------

#[test]
fn shell_plan_and_keepalive_and_file_frame_and_crypto() {
    let passwd = [
        "root:x:0:0:root:/root:/bin/bash",
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
        "dashuser:x:1000:1000::/home/dash:/bin/sh",
    ]
    .join("\n");
    assert_eq!(shell_from_passwd(&passwd, "/root"), "/bin/bash");
    assert_eq!(shell_from_passwd(&passwd, "/home/dash"), "/bin/sh");
    assert_eq!(shell_from_passwd(&passwd, "/home/missing"), "");

    let avail = |names: &[&str]| -> Box<dyn Fn(&str) -> bool> {
        let set: HashMap<String, bool> = names.iter().map(|s| ((*s).to_string(), true)).collect();
        Box::new(move |n: &str| set.contains_key(n))
    };
    assert_eq!(
        select_terminal_shell("/bin/bash", avail(&["/bin/bash", "zsh"])).unwrap(),
        "/bin/bash"
    );
    assert_eq!(
        select_terminal_shell("/bin/sh", avail(&["/bin/sh", "zsh", "bash"])).unwrap(),
        "zsh"
    );
    assert_eq!(
        select_terminal_shell("/bin/sh", avail(&["/bin/sh", "bash"])).unwrap(),
        "bash"
    );
    assert_eq!(
        select_terminal_shell("/bin/dash", avail(&["/bin/dash"])).unwrap(),
        "/bin/dash"
    );
    assert_eq!(
        select_terminal_shell("/bin/ash", avail(&["/bin/ash", "bash"])).unwrap(),
        "bash"
    );
    assert!(select_terminal_shell("", avail(&[])).is_err());

    let bash_prelude = motd_shell_prelude_for("/bin/bash");
    assert!(bash_prelude.starts_with(MOTD_PRELUDE_PREFIX));
    assert!(bash_prelude.contains(r#"exec "$1" --rcfile "$rc" -i"#));
    assert!(bash_prelude.contains("/usr/share/bash-completion/bash_completion"));
    let zsh_prelude = motd_shell_prelude_for("/usr/bin/zsh");
    assert!(zsh_prelude.contains(r#"ZDOTDIR="$rcdir" exec "$1" -i"#));
    assert!(zsh_prelude.contains("compinit -u"));
    let fish_args = motd_shell_command_args("/usr/bin/fish");
    assert_eq!(fish_args[0], "/bin/sh");
    assert_eq!(fish_args[3], "lite-motd");
    assert_eq!(fish_args[4], "/usr/bin/fish");
    let nu_prelude = motd_shell_prelude_for("/usr/bin/nu");
    assert!(nu_prelude.ends_with(r#"exec "$1""#) && !nu_prelude.contains("-i"));

    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    assert_eq!(
        windows_terminal_command_line(|_| Ok(ps.to_string())),
        ps
    );
    assert_eq!(
        windows_terminal_command_line(|_| Err("not found".to_string())),
        "cmd.exe /f:on"
    );
    assert_eq!(
        windows_terminal_command_line(|_| Ok("  ".to_string())),
        "cmd.exe /f:on"
    );

    // Keepalive filter & drop-oldest queue
    assert_eq!(REMOTE_PONG_WRITE_TIMEOUT, Duration::from_secs(5));
    assert!(REMOTE_OUTPUT_QUEUE_SIZE >= 8);
    assert!(ignore_remote_keepalive_write_error(None).is_none());
    assert!(ignore_remote_keepalive_write_error(Some("websocket write timeout")).is_none());
    assert!(ignore_remote_keepalive_write_error(Some("close sent")).is_none());
    assert!(ignore_remote_keepalive_write_error(Some("connection reset")).is_some());

    let q = RemoteOutputQueue::new(2);
    assert!(q.enqueue(b"old-1".to_vec()));
    assert!(q.enqueue(b"old-2".to_vec()));
    assert!(q.enqueue(b"new".to_vec()));
    assert_eq!(q.try_pop().unwrap(), b"old-2");
    assert_eq!(q.try_pop().unwrap(), b"new");
    q.close();
    assert!(!q.enqueue(b"late".to_vec()));

    // LTF1 binary file frames
    let uf = encode_upload_frame("ab", "cd", 1, &[0x09]).unwrap();
    assert_eq!(
        uf,
        vec![
            b'L', b'T', b'F', b'1', 1, 0, 2, b'a', b'b', 0, 2, b'c', b'd', 0, 0, 0, 0, 0, 0, 0, 1,
            0x09
        ]
    );
    let parsed_u = parse_upload_frame(&uf).unwrap();
    assert_eq!(parsed_u.request_id, "ab");
    assert_eq!(parsed_u.upload_id, "cd");
    assert_eq!(parsed_u.offset, 1);
    assert_eq!(parsed_u.payload, vec![0x09]);
    assert!(parse_download_frame(&uf).is_none());

    let df = encode_download_frame("ab", 7, &[0x09]).unwrap();
    let parsed_d = parse_download_frame(&df).unwrap();
    assert_eq!(parsed_d.request_id, "ab");
    assert_eq!(parsed_d.sequence, 7);
    assert_eq!(parsed_d.payload, vec![0x09]);
    assert!(!is_file_frame(b"ls\r"));
    assert!(is_file_frame(b"LTF1\x01"));

    // NIST SHA-256 vectors + Base64
    let mut h_empty = Sha256::new();
    h_empty.update(b"");
    assert_eq!(
        hex_lower(&h_empty.finalize()),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let mut h_abc = Sha256::new();
    h_abc.update(b"abc");
    assert_eq!(
        hex_lower(&h_abc.finalize()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let b64 = base64_encode(b"hello\x00world!");
    assert_eq!(base64_decode(&b64).unwrap(), b"hello\x00world!");
    assert!(base64_decode("!!!invalid").is_err());
}

// ---------- 6. file_manager comprehensive tests ----------

#[test]
fn file_manager_uploads_downloads_copy_delete_list_and_busy() {
    let dir = TempDir::new().unwrap();
    let writer = RecordingWriter::new(true);
    let mgr = FileManager::new(writer.clone());

    // Malformed LTF1 passes through to terminal
    assert!(!mgr.enqueue_file_frame(&[b'L', b'T', b'F', b'1', 0xff]));

    // Sequential upload without explicit offset (browser mode)
    let target = dir.path().join("browser.bin");
    let first = vec![b'a'; 256 * 1024];
    let second = b"x".to_vec();
    mgr.start_upload(&FileRequest {
        r#type: "file.upload.start".into(),
        id: "start".into(),
        path: target.to_string_lossy().into(),
        size: (first.len() + second.len()) as i64,
        ..Default::default()
    });
    let uid = upload_id_from(&writer.last());
    for chunk in [&first[..], &second[..]] {
        let payload = serde_json::to_vec(&json!({
            "type": "file.upload.chunk",
            "id": "chunk",
            "upload_id": uid,
            "data": base64_encode(chunk),
        }))
        .unwrap();
        mgr.handle(&payload);
        assert_eq!(writer.last()["ok"], json!(true));
    }
    mgr.finish_upload(&FileRequest {
        r#type: "file.upload.finish".into(),
        id: "finish".into(),
        upload_id: uid,
        ..Default::default()
    });
    assert_eq!(writer.last()["ok"], json!(true));
    let actual = fs::read(&target).unwrap();
    assert_eq!(actual.len(), first.len() + second.len());
    assert_eq!(*actual.last().unwrap(), b'x');

    // Explicit offset 0 after progress is rejected
    let rewind = dir.path().join("rewind.bin");
    mgr.start_upload(&FileRequest {
        r#type: "file.upload.start".into(),
        id: "s".into(),
        path: rewind.to_string_lossy().into(),
        size: 6,
        ..Default::default()
    });
    let uid = upload_id_from(&writer.last());
    mgr.upload_chunk(FileRequest {
        r#type: "file.upload.chunk".into(),
        id: "c0".into(),
        upload_id: uid.clone(),
        offset: Some(0),
        data: base64_encode(b"abc"),
        ..Default::default()
    });
    assert_eq!(writer.last()["ok"], json!(true));
    mgr.upload_chunk(FileRequest {
        r#type: "file.upload.chunk".into(),
        id: "c1".into(),
        upload_id: uid.clone(),
        offset: Some(0),
        data: base64_encode(b"xyz"),
        ..Default::default()
    });
    assert_eq!(writer.last()["ok"], json!(false));
    assert_eq!(writer.last()["error"], json!("upload chunk offset mismatch"));
    mgr.cancel_upload(&FileRequest {
        r#type: "file.upload.cancel".into(),
        id: "cancel".into(),
        upload_id: uid,
        ..Default::default()
    });

    // Out-of-order upload parking + flush + overwrite
    let ooo = dir.path().join("ooo.bin");
    fs::write(&ooo, b"old").unwrap();
    mgr.start_upload(&FileRequest {
        r#type: "file.upload.start".into(),
        id: "s".into(),
        path: ooo.to_string_lossy().into(),
        size: 6,
        overwrite: true,
        ..Default::default()
    });
    let uid = upload_id_from(&writer.last());
    let before = writer.count();
    mgr.upload_chunk(FileRequest {
        r#type: "file.upload.chunk".into(),
        id: "c1".into(),
        upload_id: uid.clone(),
        offset: Some(3),
        data: base64_encode(b"xyz"),
        ..Default::default()
    });
    assert_eq!(writer.count(), before, "future chunk should park");
    mgr.upload_chunk(FileRequest {
        r#type: "file.upload.chunk".into(),
        id: "c0".into(),
        upload_id: uid.clone(),
        offset: Some(0),
        data: base64_encode(b"abc"),
        ..Default::default()
    });
    assert_eq!(writer.count(), before + 2, "prefix should flush parked chunk");
    mgr.finish_upload(&FileRequest {
        r#type: "file.upload.finish".into(),
        id: "fin".into(),
        upload_id: uid,
        ..Default::default()
    });
    assert_eq!(writer.last()["ok"], json!(true));
    assert_eq!(fs::read(&ooo).unwrap(), b"abcxyz");

    // Binary streaming download
    mgr.download(&FileRequest {
        r#type: "file.download".into(),
        id: "dl-bin".into(),
        path: ooo.to_string_lossy().into(),
        binary: true,
        ..Default::default()
    });
    let frames = writer.binary_frames();
    assert_eq!(frames.len(), 1);
    let parsed = parse_download_frame(&frames[0]).unwrap();
    assert_eq!(parsed.request_id, "dl-bin");
    assert_eq!(parsed.sequence, 0);
    assert_eq!(parsed.payload, b"abcxyz");

    // Download error frame for missing file
    mgr.download(&FileRequest {
        r#type: "file.download".into(),
        id: "dl-miss".into(),
        path: dir.path().join("nope.bin").to_string_lossy().into(),
        ..Default::default()
    });
    assert_eq!(writer.last()["type"], json!("file.download.error"));

    // Root rename/delete blocked; dir copy into itself & existing destination rejected
    mgr.rename(&FileRequest {
        r#type: "file.rename".into(),
        id: "rn-root".into(),
        path: filesystem_roots()[0].clone(),
        destination: dir.path().join("x").to_string_lossy().into(),
        ..Default::default()
    });
    assert_eq!(writer.last()["ok"], json!(false));

    let sub = dir.path().join("sub");
    fs::create_dir_all(sub.join("nested")).unwrap();
    fs::write(sub.join("nested/f.txt"), b"nested").unwrap();
    assert!(copy_path(
        &sub.to_string_lossy(),
        &sub.join("inside").to_string_lossy()
    )
    .is_err());
    let sub_copy = dir.path().join("sub-copy");
    copy_path(&sub.to_string_lossy(), &sub_copy.to_string_lossy()).unwrap();
    assert_eq!(fs::read(sub_copy.join("nested/f.txt")).unwrap(), b"nested");
    assert!(copy_path(&sub.to_string_lossy(), &sub_copy.to_string_lossy()).is_err());

    // Directory deletion requires recursive=true
    mgr.remove(
        &FileRequest {
            r#type: "file.delete".into(),
            id: "del-dir".into(),
            path: sub_copy.to_string_lossy().into(),
            recursive: false,
            ..Default::default()
        },
        &CancelToken::new(),
    );
    assert_eq!(writer.last()["ok"], json!(false));
    assert_eq!(
        writer.last()["error"],
        json!("directory deletion requires recursive confirmation")
    );

    // file.list truncation under tight byte budget
    mgr.set_max_list_json_bytes_for_test(240);
    mgr.list(&FileRequest {
        r#type: "file.list".into(),
        id: "ls-trunc".into(),
        path: dir.path().to_string_lossy().into(),
        ..Default::default()
    });
    assert_eq!(writer.last()["ok"], json!(false));
    assert_eq!(writer.last()["error"], json!("directory listing truncated"));
    assert_eq!(writer.last()["data"]["truncated"], json!(true));

    // Concurrent upload cap (2) & session reservation limit (2 GiB)
    let w2 = RecordingWriter::new(false);
    let m2 = FileManager::new_direct(w2.clone());
    m2.start_upload(&FileRequest {
        r#type: "file.upload.start".into(),
        id: "big".into(),
        path: dir.path().join("big.bin").to_string_lossy().into(),
        size: MAX_FILE_TRANSFER_SIZE,
        ..Default::default()
    });
    assert_eq!(w2.last()["ok"], json!(true));
    m2.start_upload(&FileRequest {
        r#type: "file.upload.start".into(),
        id: "over".into(),
        path: dir.path().join("over.bin").to_string_lossy().into(),
        size: 1,
        ..Default::default()
    });
    assert_eq!(w2.last()["ok"], json!(false));
    m2.close();

    // Busy when worker queue is full
    let busy_writer = RecordingWriter::new(false);
    let busy_mgr = FileManager::new_with_limits(busy_writer.clone(), 1, 1);
    let (enter_tx, enter_rx) = std::sync::mpsc::channel();
    let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
    let unblock_rx = Arc::new(Mutex::new(unblock_rx));
    let enter_tx = Arc::new(Mutex::new(enter_tx));
    busy_mgr.set_before_handle_for_test(Some(Arc::new(move || {
        let _ = enter_tx.lock().unwrap().send(());
        let _ = unblock_rx.lock().unwrap().recv();
    })));
    let mk_list = |id: &str| {
        serde_json::to_vec(&json!({
            "type": "file.list",
            "id": id,
            "path": dir.path().to_string_lossy(),
        }))
        .unwrap()
    };
    busy_mgr.enqueue(&mk_list("one"));
    enter_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    busy_mgr.enqueue(&mk_list("queued"));
    busy_mgr.enqueue(&mk_list("busy"));
    let busy_found = busy_writer
        .messages()
        .into_iter()
        .find(|m| m["id"] == json!("busy"))
        .expect("busy response expected");
    assert_eq!(busy_found["ok"], json!(false));
    assert!(busy_found["error"]
        .as_str()
        .unwrap_or("")
        .contains("busy"));
    let _ = unblock_tx.send(());
    busy_mgr.close();
    mgr.close();
}

// ---------- 7. mcp_file session tests ----------

#[tokio::test]
async fn mcp_file_out_of_order_chunk_does_not_block_list_and_cancel_stops_write() {
    let dir = TempDir::new().unwrap();
    let lease = "lease-mcp-file-test";
    let cancel = CancelToken::new();

    // Start upload
    let target = dir.path().join("chunked.bin");
    let start_req = serde_json::to_vec(&json!({
        "type": "file.upload.start",
        "id": "s1",
        "path": target.to_string_lossy(),
        "size": 6,
    }))
    .unwrap();
    let start_resp = execute_mcp_file_for_lease(&cancel, lease, &start_req)
        .await
        .unwrap();
    assert_eq!(start_resp["ok"], json!(true));
    let uid = upload_id_from(&start_resp);

    // Send out-of-order chunk offset=3 concurrently in background (parks waiting for offset=0)
    let c1_cancel = cancel.clone();
    let c1_req = serde_json::to_vec(&json!({
        "type": "file.upload.chunk",
        "id": "c1",
        "upload_id": uid,
        "offset": 3,
        "data": base64_encode(b"xyz"),
    }))
    .unwrap();
    let c1_task = tokio::spawn(async move {
        execute_mcp_file_for_lease(&c1_cancel, lease, &c1_req).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // While c1 is parked waiting, file.list MUST NOT block!
    let list_req = serde_json::to_vec(&json!({
        "type": "file.list",
        "id": "l1",
        "path": dir.path().to_string_lossy(),
    }))
    .unwrap();
    let list_resp = tokio::time::timeout(
        Duration::from_secs(2),
        execute_mcp_file_for_lease(&cancel, lease, &list_req),
    )
    .await
    .expect("file.list blocked by parked upload chunk")
    .unwrap();
    assert_eq!(list_resp["ok"], json!(true));

    // Now send offset=0 -> unblocks c1 too!
    let c0_req = serde_json::to_vec(&json!({
        "type": "file.upload.chunk",
        "id": "c0",
        "upload_id": uid,
        "offset": 0,
        "data": base64_encode(b"abc"),
    }))
    .unwrap();
    let c0_resp = execute_mcp_file_for_lease(&cancel, lease, &c0_req)
        .await
        .unwrap();
    assert_eq!(c0_resp["ok"], json!(true));
    let c1_resp = tokio::time::timeout(Duration::from_secs(2), c1_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(c1_resp["ok"], json!(true));

    let fin_req = serde_json::to_vec(&json!({
        "type": "file.upload.finish",
        "id": "f1",
        "upload_id": uid,
    }))
    .unwrap();
    let fin_resp = execute_mcp_file_for_lease(&cancel, lease, &fin_req)
        .await
        .unwrap();
    assert_eq!(fin_resp["ok"], json!(true));
    assert_eq!(fs::read(&target).unwrap(), b"abcxyz");

    // Download handle begin/read/close
    let dl_begin = serde_json::to_vec(&json!({
        "type": "file.download.begin",
        "id": "db1",
        "path": target.to_string_lossy(),
    }))
    .unwrap();
    let db_resp = execute_mcp_file_for_lease(&cancel, lease, &dl_begin)
        .await
        .unwrap();
    assert_eq!(db_resp["ok"], json!(true));
    let dl_id = db_resp["data"]["download_id"].as_str().unwrap().to_string();

    let dl_read = serde_json::to_vec(&json!({
        "type": "file.download.read",
        "id": "dr1",
        "download_id": dl_id,
        "offset": 0,
        "max_bytes": 64,
    }))
    .unwrap();
    let dr_resp = execute_mcp_file_for_lease(&cancel, lease, &dl_read)
        .await
        .unwrap();
    assert_eq!(dr_resp["ok"], json!(true));
    assert_eq!(
        base64_decode(dr_resp["data"]["content"].as_str().unwrap()).unwrap(),
        b"abcxyz"
    );

    let dl_close = serde_json::to_vec(&json!({
        "type": "file.download.close",
        "id": "dc1",
        "download_id": dl_id,
    }))
    .unwrap();
    let dc_resp = execute_mcp_file_for_lease(&cancel, lease, &dl_close)
        .await
        .unwrap();
    assert_eq!(dc_resp["ok"], json!(true));

    // Pre-cancelled token refuses write without creating file
    let cancelled = CancelToken::new();
    cancelled.cancel();
    let ghost = dir.path().join("ghost.txt");
    let w_req = serde_json::to_vec(&json!({
        "type": "file.write",
        "id": "w-cancel",
        "path": ghost.to_string_lossy(),
        "content": "nope",
    }))
    .unwrap();
    assert!(execute_mcp_file_for_lease(&cancelled, lease, &w_req)
        .await
        .is_err());
    assert!(!ghost.exists());

    close_mcp_file_session(lease);
}

// ---------- 8. Live Unix PTY + multiplexed remote WS test ----------

#[cfg(unix)]
#[tokio::test]
async fn remote_session_live_unix_pty_and_multiplexed_files() {
    use futures_util::{SinkExt, StreamExt};
    use lite_plus_agent::terminal::start_remote_session;
    use lite_plus_agent::ws::{SafeConn, WsStream};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::tungstenite::Message;

    let _guard = global_test_lock().lock().await;
    let orig_cfg = flags::global();

    // 1. Disabled remote control returns remote.error immediately
    let mut cfg = Config::default();
    cfg.remote_control_enabled = false;
    flags::set_global(cfg.clone());
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();
            let msg = ws.next().await.unwrap().unwrap();
            let text = msg.into_text().unwrap();
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["type"], json!("remote.error"));
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (ws_client, _) = tokio_tungstenite::client_async(
            format!("ws://{addr}/remote"),
            WsStream::Plain(tcp),
        )
        .await
        .unwrap();
        let conn = SafeConn::new(ws_client);
        start_remote_session(conn.clone()).await;
        let _ = conn.close().await;
        srv.await.unwrap();
    }

    // 2. Enabled remote control spawns real Unix PTY + handles heartbeat, resize, command I/O, and file ops
    cfg.remote_control_enabled = true;
    flags::set_global(cfg);
    let dir = TempDir::new().unwrap();
    let upload_path: PathBuf = dir.path().join("ws-upload.bin");
    let upload_path_srv = upload_path.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();

        // Expect remote.ready first
        let ready_text = ws.next().await.unwrap().unwrap().into_text().unwrap();
        let ready: Value = serde_json::from_str(&ready_text).unwrap();
        assert_eq!(ready["type"], json!("remote.ready"));
        assert_eq!(ready["file_transfer"], json!(2));

        // Send heartbeat, resize, PTY command, and multiplexed file.upload.start
        ws.send(Message::Text(json!({"type":"heartbeat"}).to_string().into()))
            .await
            .unwrap();
        ws.send(Message::Text(
            json!({"type":"resize","cols":100,"rows":30})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        ws.send(Message::Binary(b"echo LITE_PTY_MARKER_OK\n".to_vec().into()))
            .await
            .unwrap();
        ws.send(Message::Text(
            json!({
                "type": "file.upload.start",
                "id": "up-s",
                "path": upload_path_srv.to_string_lossy(),
                "size": 5,
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

        let mut got_heartbeat = false;
        let mut got_pty_marker = false;
        let mut pty_acc = String::new();
        let mut upload_done = false;
        let mut upload_id: Option<String> = None;

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && !(got_heartbeat && got_pty_marker && upload_done) {
            let next = tokio::time::timeout(Duration::from_secs(3), ws.next())
                .await
                .expect("timed out waiting for remote session frame");
            let Some(Ok(frame)) = next else {
                break;
            };
            match frame {
                Message::Text(txt) => {
                    let v: Value = serde_json::from_str(&txt).unwrap();
                    if v["type"] == json!("heartbeat") {
                        got_heartbeat = true;
                    } else if v["type"] == json!("file.response") && v["id"] == json!("up-s") {
                        assert_eq!(v["ok"], json!(true));
                        let uid = v["data"]["upload_id"].as_str().unwrap().to_string();
                        let bin = encode_upload_frame("up-c", &uid, 0, b"hello").unwrap();
                        upload_id = Some(uid);
                        ws.send(Message::Binary(bin.into())).await.unwrap();
                    } else if v["type"] == json!("file.response") && v["id"] == json!("up-c") {
                        assert_eq!(v["ok"], json!(true));
                        ws.send(Message::Text(
                            json!({
                                "type": "file.upload.finish",
                                "id": "up-f",
                                "upload_id": upload_id.as_deref().unwrap(),
                            })
                            .to_string()
                            .into(),
                        ))
                        .await
                        .unwrap();
                    } else if v["type"] == json!("file.response") && v["id"] == json!("up-f") {
                        assert_eq!(v["ok"], json!(true));
                        upload_done = true;
                    }
                }
                Message::Binary(bytes) => {
                    pty_acc.push_str(&String::from_utf8_lossy(&bytes));
                    if pty_acc.contains("LITE_PTY_MARKER_OK") {
                        got_pty_marker = true;
                    }
                }
                _ => {}
            }
        }
        assert!(got_heartbeat, "missing heartbeat echo");
        assert!(got_pty_marker, "missing PTY output marker; got: {pty_acc:?}");
        assert!(upload_done, "multiplexed LTF1 binary upload did not finish");
        let _ = ws.close(None).await;
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let (ws_client, _) =
        tokio_tungstenite::client_async(format!("ws://{addr}/remote"), WsStream::Plain(tcp))
            .await
            .unwrap();
    let conn = SafeConn::new(ws_client);
    let session = tokio::spawn({
        let conn = conn.clone();
        async move {
            start_remote_session(conn.clone()).await;
            let _ = conn.close().await;
        }
    });

    srv.await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), session)
        .await
        .expect("remote session did not shut down cleanly")
        .unwrap();
    assert_eq!(fs::read(&upload_path).unwrap(), b"hello");

    flags::set_global(orig_cfg);
}

// ---------- 9. B4 Audit Fix Regression Tests (P1-1, P1-2, P1-4, P2-2, P2-3, P2-4) ----------

#[tokio::test]
async fn b4_p1_1_remote_writer_busy_queue_and_invalid_offset_never_panic_on_tokio() {
    use futures_util::StreamExt;
    use lite_plus_agent::terminal::RemoteWriter;
    use lite_plus_agent::ws::{SafeConn, WsStream};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::tungstenite::Message;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();
        let mut received = Vec::new();
        while received.len() < 2 {
            let frame = tokio::time::timeout(Duration::from_secs(3), ws.next())
                .await
                .expect("timed out waiting for error frames")
                .unwrap()
                .unwrap();
            if let Message::Text(txt) = frame {
                received.push(serde_json::from_str::<Value>(&txt).unwrap());
            }
        }
        received
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let (ws_client, _) =
        tokio_tungstenite::client_async(format!("ws://{addr}/remote"), WsStream::Plain(tcp))
            .await
            .unwrap();
    let conn = SafeConn::new(ws_client);
    let done = CancelToken::new();
    let (writer, writer_task) = RemoteWriter::spawn(conn.clone(), done.clone());
    let mgr = FileManager::new_with_limits(writer, 1, 1);

    let (enter_tx, enter_rx) = std::sync::mpsc::channel();
    let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
    let enter_tx = Arc::new(Mutex::new(enter_tx));
    let unblock_rx = Arc::new(Mutex::new(unblock_rx));
    mgr.set_before_handle_for_test(Some(Arc::new(move || {
        let _ = enter_tx.lock().unwrap().send(());
        let _ = unblock_rx.lock().unwrap().recv();
    })));

    // 1. Call enqueue_file_frame with offset > 2GiB directly on a Tokio worker thread (must not panic!)
    let bad_frame = encode_upload_frame("bad-off", "up-1", u64::MAX, b"x").unwrap();
    assert!(mgr.enqueue_file_frame(&bad_frame));

    // 2. Fill worker + 1-slot queue and trigger "file manager is busy" directly on Tokio worker thread!
    let dir = TempDir::new().unwrap();
    let mk_list = |id: &str| {
        serde_json::to_vec(&json!({
            "type": "file.list",
            "id": id,
            "path": dir.path().to_string_lossy(),
        }))
        .unwrap()
    };
    mgr.enqueue(&mk_list("one"));
    tokio::task::spawn_blocking(move || enter_rx.recv_timeout(Duration::from_secs(2)).unwrap())
        .await
        .unwrap();
    mgr.enqueue(&mk_list("queued"));
    mgr.enqueue(&mk_list("busy"));

    let frames = srv.await.unwrap();
    assert_eq!(frames[0]["id"], json!("bad-off"));
    assert_eq!(frames[0]["ok"], json!(false));
    assert_eq!(frames[0]["error"], json!("upload chunk offset mismatch"));
    assert_eq!(frames[1]["id"], json!("busy"));
    assert_eq!(frames[1]["ok"], json!(false));
    assert_eq!(frames[1]["error"], json!("file manager is busy"));

    let _ = unblock_tx.send(());
    done.cancel();
    writer_task.abort();
    mgr.close();
    let _ = conn.close().await;
}

#[tokio::test]
async fn b4_p1_2_and_p1_1_pty_eof_ok_zero_and_live_reader_invalid_offset() {
    use futures_util::{SinkExt, StreamExt};
    use lite_plus_agent::terminal::{start_remote_session_with_terminal, Terminal};
    use lite_plus_agent::ws::{SafeConn, WsStream};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::tungstenite::Message;

    struct MockEofTerminal {
        read_calls: AtomicUsize,
        release_eof: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl Terminal for MockEofTerminal {
        fn read(&self, _buf: &mut [u8]) -> std::io::Result<usize> {
            self.read_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(rx) = self.release_eof.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            // Simulate macOS/FreeBSD PTY master returning Ok(0) EOF after shell exit.
            Ok(0)
        }
        fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn resize(&self, _cols: u16, _rows: u16) -> std::io::Result<()> {
            Ok(())
        }
        fn close(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let (eof_tx, eof_rx) = std::sync::mpsc::channel();
    let term = Arc::new(MockEofTerminal {
        read_calls: AtomicUsize::new(0),
        release_eof: Mutex::new(Some(eof_rx)),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();
        let ready: Value =
            serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
        assert_eq!(ready["type"], json!("remote.ready"));

        // Send an out-of-range LTF1 frame into reader_task (Tokio worker); must reply cleanly, not panic.
        let bad_frame = encode_upload_frame("live-bad", "u1", u64::MAX, b"z").unwrap();
        ws.send(Message::Binary(bad_frame.into())).await.unwrap();

        let err_resp: Value = serde_json::from_str(
            &tokio::time::timeout(Duration::from_secs(3), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(err_resp["id"], json!("live-bad"));
        assert_eq!(err_resp["ok"], json!(false));
        assert_eq!(err_resp["error"], json!("upload chunk offset mismatch"));

        // Trigger PTY Ok(0) EOF -> session must exit promptly without spinning!
        let _ = eof_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(3), ws.next()).await;
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let (ws_client, _) =
        tokio_tungstenite::client_async(format!("ws://{addr}/remote"), WsStream::Plain(tcp))
            .await
            .unwrap();
    let conn = SafeConn::new(ws_client);
    let term_for_assert = Arc::clone(&term);

    tokio::time::timeout(
        Duration::from_secs(5),
        start_remote_session_with_terminal(conn.clone(), term),
    )
    .await
    .expect("remote session hung instead of exiting on PTY Ok(0) EOF");
    let _ = conn.close().await;
    srv.await.unwrap();
    assert_eq!(
        term_for_assert.read_calls.load(Ordering::SeqCst),
        1,
        "PTY reader spun after Ok(0) EOF"
    );
}

#[test]
fn b4_p1_4_p2_2_p2_4_keepalive_utf8_truncation_and_decode_guard() {
    // P1-4: keepalive error filter must not swallow real connection closed errors
    assert!(ignore_remote_keepalive_write_error(Some("use of closed network connection")).is_some());
    assert!(ignore_remote_keepalive_write_error(Some("connection closed")).is_some());
    assert!(ignore_remote_keepalive_write_error(Some("websocket write timeout")).is_none());
    assert!(ignore_remote_keepalive_write_error(Some("Sending after closing is not allowed")).is_none());

    // P2-2: LimitedWriter must preserve intact multi-byte UTF-8 chars on exact boundaries
    let cases: &[(&str, usize, &str)] = &[
        ("你好世界", 6, "你好\n[truncated]"),
        ("你好世界", 5, "你\n[truncated]"),
        ("你好世界", 4, "你\n[truncated]"),
        ("你好世界", 3, "你\n[truncated]"),
        ("你好世界", 2, "\n[truncated]"),
        ("😀😁", 4, "😀\n[truncated]"),
        ("😀😁", 3, "\n[truncated]"),
        ("abcdefghij", 8, "abcdefgh\n[truncated]"),
    ];
    for &(input, limit, want) in cases {
        let mut lw = LimitedWriter::new(limit);
        let written = lw.write(input.as_bytes()).unwrap();
        assert_eq!(written, input.len());
        let got = String::from_utf8(lw.bytes()).expect("truncated output must be valid UTF-8");
        assert_eq!(got, want, "input={input:?} limit={limit}");
    }

    // P2-4: Non-UTF8 even-length bytes without BOM/NUL must not be garbled as UTF-16LE
    let non_utf16: &[u8] = &[0x80, 0x81, 0x82, 0x83];
    assert_eq!(decode_command_output(non_utf16), "\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}");
    // BOM-less UTF-16LE containing non-UTF8 sequence + NUL ("éK") still decodes cleanly
    assert_eq!(decode_command_output(&[0xE9, 0x00, b'K', 0x00]), "éK");
    // UTF-16LE with BOM still decodes cleanly
    assert_eq!(decode_command_output(&[0xFF, 0xFE, b'O', 0, b'K', 0]), "OK");
}

#[cfg(unix)]
#[tokio::test]
async fn b4_p2_3_mcp_revoked_lease_mid_flight_reports_124_and_never_spawns_when_pre_cancelled() {
    let _guard = global_test_lock().lock().await;
    reset_mcp_state_for_test();
    let orig_cfg = flags::global();
    let mut cfg = Config::default();
    cfg.remote_control_enabled = true;
    flags::set_global(cfg);
    set_task_log(None);

    let recorded: Arc<Mutex<Vec<(String, String, i32)>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let rec = Arc::clone(&recorded);
        set_upload_task_result_hook_for_test(Some(Arc::new(move |id, res, code, _, _| {
            rec.lock()
                .unwrap()
                .push((id.to_string(), res.to_string(), code));
            true
        })));
    }

    // Revoking lease while command runs must report "MCP execution lease has expired" with exit 124
    let handle = tokio::spawn(execute_mcp_exec(v2::MCPExecParams {
        task_id: "mcp-rev-mid".to_string(),
        lease_id: "ls-rev-mid".to_string(),
        command: "sleep 30".to_string(),
        ..Default::default()
    }));
    tokio::time::sleep(Duration::from_millis(120)).await;
    revoke_mcp_lease("ls-rev-mid");
    handle.await.unwrap();
    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].1, "MCP execution lease has expired");
        assert_eq!(recs[0].2, 124);
    }

    // Revoked lease before execute_mcp_exec never spawns command
    recorded.lock().unwrap().clear();
    let dir = TempDir::new().unwrap();
    let marker = dir.path().join("must-not-run.txt");
    execute_mcp_exec(v2::MCPExecParams {
        task_id: "mcp-rev-pre".to_string(),
        lease_id: "ls-rev-mid".to_string(),
        command: format!("touch '{}'", marker.display()),
        ..Default::default()
    })
    .await;
    assert!(!marker.exists(), "command ran on already-revoked lease");
    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].1, "MCP execution lease has expired");
    }

    reset_mcp_state_for_test();
    set_upload_task_result_hook_for_test(None);
    flags::set_global(orig_cfg);
}

#[test]
fn test_external_audit_agent_fixes_mcp_zero_deadline_and_write_mode_0600() {
    use lite_plus_agent::server::mcp::parse_mcp_deadline;

    // ag-3-2: Go zero time.Time ("0001-01-01T00:00:00Z") must be ignored like unset
    assert!(parse_mcp_deadline(&["0001-01-01T00:00:00Z"]).is_none());
    assert!(parse_mcp_deadline(&["0001-01-01T00:00:00.000000000Z", ""]).is_none());
    let future = "2099-01-01T00:00:00Z";
    let parsed = parse_mcp_deadline(&["0001-01-01T00:00:00Z", future]).unwrap();
    assert_eq!(parsed.to_rfc3339(), "2099-01-01T00:00:00+00:00");

    // ag-6-2: file.write temp file must be created with 0600 on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let writer = RecordingWriter::new(false);
        let mgr = FileManager::new_direct(writer.clone());
        let target = dir.path().join("secret-write.txt");
        mgr.write(
            &FileRequest {
                r#type: "file.write".into(),
                id: "w-0600".into(),
                path: target.to_string_lossy().into_owned(),
                data: "top-secret".into(),
                overwrite: true,
                ..Default::default()
            },
            &CancelToken::new(),
        );
        assert_eq!(writer.last()["ok"], json!(true));
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "file.write must produce 0600, got {mode:o}");
    }
}
