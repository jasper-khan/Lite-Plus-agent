use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use lite_plus_agent::protocol::v2;
#[cfg(unix)]
use lite_plus_agent::server::nodemgt_hook::nodemgt_handle_control;
use lite_plus_agent::server::nodemgt_hook::{
    has_active_nodemgt_runtime, resolve_nodemgt_runner_binary, resolve_unix_ipc_dir,
    start_nodemgt_runtime_with_binary, stop_nodemgt_runtime, RpcSender, IPC_HELLO_READ_TIMEOUT,
    IPC_READY_TIMEOUT,
};
use lite_plus_agent::server::websocket::{process_v2_event, reset_seen_events_for_test};

#[tokio::test]
async fn test_nodemgt_before_start_returns_false_and_forgets_event() {
    stop_nodemgt_runtime();
    reset_seen_events_for_test();
    assert!(!has_active_nodemgt_runtime());

    let params = json!({"operation_id": "op-0", "kind": "applyConfig", "payload": {}});
    assert!(
        !process_v2_event(None, v2::METHOD_NODEMGT_CONTROL, Some(&params), "ev-unstarted").await
    );
    // Because unhandled events are forgotten, retrying the same event_id still invokes the path
    // instead of returning a false positive duplicate-seen true.
    assert!(
        !process_v2_event(None, v2::METHOD_NODEMGT_CONTROL, Some(&params), "ev-unstarted").await
    );
}

#[cfg(unix)]
fn write_python_mock_runner(dir: &std::path::Path, script_body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let path = dir.join("mock-nodemgt-runner");
    std::fs::write(&path, format!("#!/usr/bin/env python3\n{script_body}")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// Tests auth token enforcement, UDS immediate unlink, 1-worker Tokio deadlock freedom,
/// large >128KiB payloads, upstream RPC error propagation, and clean shutdown.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_nodemgt_bridge_bidirectional_ndjson_single_worker_and_error_propagation() {
    stop_nodemgt_runtime();
    reset_seen_events_for_test();

    let dir = tempfile::tempdir().unwrap();
    let script = r#"
import argparse, json, os, socket, sys

p = argparse.ArgumentParser()
p.add_argument("-ipc-net", dest="ipc_net")
p.add_argument("-ipc-addr", dest="ipc_addr")
p.add_argument("-config", dest="config")
p.add_argument("-udp-probe", dest="udp_probe")
args = p.parse_args()

token = sys.stdin.readline().strip()

# 1. Verify bogus token connection is rejected without tearing down the listener.
bad = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
bad.connect(args.ipc_addr)
bad.sendall((json.dumps({"type": "hello", "token": "wrong-token"}) + "\n").encode())
bad.close()

# 2. Authenticate properly.
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(args.ipc_addr)
f = s.makefile("rwb", buffering=0)
f.write((json.dumps({"type": "hello", "token": token}) + "\n").encode())
f.write((json.dumps({"type": "ready"}) + "\n").encode())

def read_frame():
    line = f.readline()
    if not line:
        return None
    return json.loads(line.decode())

def write_frame(obj):
    f.write((json.dumps(obj) + "\n").encode())

while True:
    msg = read_frame()
    if msg is None:
        break
    if msg.get("type") == "control":
        params = msg.get("params") or {}
        kind = params.get("kind")
        if kind == "syncCallback":
            # Verify UDS path was unlinked immediately after accept.
            sock_unlinked = not os.path.exists(args.ipc_addr)
            # Trigger synchronous upstream RPC while control is still in flight!
            write_frame({
                "type": "rpc",
                "id": 10,
                "method": "nodemgt.controlResult",
                "params": {
                    "operation_id": params.get("operation_id"),
                    "status": "applied",
                    "sock_unlinked": sock_unlinked,
                    "udp_probe": args.udp_probe,
                    "blob_len": len(params.get("blob", "")),
                    "event_id": msg.get("event_id", ""),
                },
            })
            resp = read_frame()
            ok = resp is not None and resp.get("type") == "rpc_resp" and resp.get("id") == 10 and not resp.get("error")
            write_frame({"type": "control_resp", "id": msg["id"], "handled": ok})
        elif kind == "usageErrorCheck":
            write_frame({
                "type": "rpc",
                "id": 11,
                "method": "nodemgt.usage",
                "params": {"user_id": "u1", "bytes": 1234567890123, "batch_id": "b1"},
            })
            resp = read_frame()
            err_ok = (
                resp is not None
                and resp.get("type") == "rpc_resp"
                and resp.get("id") == 11
                and "503" in (resp.get("error") or "")
            )
            write_frame({"type": "control_resp", "id": msg["id"], "handled": err_ok})
        else:
            write_frame({"type": "control_resp", "id": msg["id"], "handled": False})
"#;
    let runner = write_python_mock_runner(dir.path(), script);

    let recorded: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = recorded.clone();
    let sender: RpcSender = Arc::new(move |method: String, params: Value| {
        let rec = rec_clone.clone();
        Box::pin(async move {
            rec.lock().unwrap().push((method.clone(), params));
            if method == v2::METHOD_NODEMGT_USAGE {
                return Err("status code: 503,upstream unavailable".to_string());
            }
            Ok(())
        })
    });

    let cfg_path = dir.path().join("config.json");
    start_nodemgt_runtime_with_binary(
        &runner,
        cfg_path.to_str().unwrap(),
        "127.0.0.1:3478",
        sender,
    )
    .await
    .expect("mock runner should start");
    assert!(has_active_nodemgt_runtime());

    // Large >128KiB payload + synchronous callback during in-flight control on 1-worker runtime.
    let large_blob = "x".repeat(150 * 1024);
    let ctrl_params = json!({
        "operation_id": "op-sync-1",
        "kind": "syncCallback",
        "blob": large_blob,
    });
    let handled = process_v2_event(
        None,
        v2::METHOD_NODEMGT_CONTROL,
        Some(&ctrl_params),
        "ev-sync-1",
    )
    .await;
    assert!(handled, "syncCallback control must succeed on 1 worker");

    // Verify usage RPC error propagates faithfully back to runner (preserving pending-usage retry).
    let err_params = json!({"operation_id": "op-err-1", "kind": "usageErrorCheck"});
    let err_ok = process_v2_event(
        None,
        v2::METHOD_NODEMGT_PROBE,
        Some(&err_params),
        "ev-err-1",
    )
    .await;
    assert!(err_ok, "runner must receive 503 error string in rpc_resp");

    let calls = recorded.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, v2::METHOD_NODEMGT_CONTROL_RESULT);
    assert_eq!(calls[0].1["sock_unlinked"], Value::Bool(true));
    assert_eq!(calls[0].1["udp_probe"], json!("127.0.0.1:3478"));
    assert_eq!(calls[0].1["blob_len"], json!(150 * 1024));
    assert_eq!(calls[0].1["event_id"], json!("ev-sync-1"));
    assert_eq!(calls[1].0, v2::METHOD_NODEMGT_USAGE);
    assert_eq!(calls[1].1["bytes"], json!(1_234_567_890_123_i64));

    stop_nodemgt_runtime();
    assert!(!has_active_nodemgt_runtime());
}

#[cfg(unix)]
#[tokio::test]
async fn test_nodemgt_bridge_unexpected_runner_exit_unblocks_and_clears_handle() {
    stop_nodemgt_runtime();
    reset_seen_events_for_test();

    let dir = tempfile::tempdir().unwrap();
    let script = r#"
import argparse, json, socket, sys

p = argparse.ArgumentParser()
p.add_argument("-ipc-net", dest="ipc_net")
p.add_argument("-ipc-addr", dest="ipc_addr")
p.add_argument("-config", dest="config")
p.add_argument("-udp-probe", dest="udp_probe")
args = p.parse_args()

token = sys.stdin.readline().strip()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(args.ipc_addr)
f = s.makefile("rwb", buffering=0)
f.write((json.dumps({"type": "hello", "token": token}) + "\n").encode())
f.write((json.dumps({"type": "ready"}) + "\n").encode())
# Crash immediately upon receiving first control frame without sending control_resp.
_ = f.readline()
sys.exit(1)
"#;
    let runner = write_python_mock_runner(dir.path(), script);
    let sender: RpcSender = Arc::new(|_, _| Box::pin(async { Ok(()) }));

    start_nodemgt_runtime_with_binary(&runner, "", "", sender)
        .await
        .expect("runner should start");
    assert!(has_active_nodemgt_runtime());

    let res = tokio::time::timeout(
        Duration::from_secs(5),
        nodemgt_handle_control(Some(&json!({"kind": "applyConfig"})), "ev-crash"),
    )
    .await
    .expect("crashed runner must unblock waiter promptly");
    assert_eq!(res, None);

    // Give reader teardown a brief moment to clear global slot.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!has_active_nodemgt_runtime());
}

fn find_built_nodemgt_runner() -> Option<PathBuf> {
    if let Some(p) = resolve_nodemgt_runner_binary() {
        return Some(p);
    }
    let bin_name = if cfg!(windows) {
        "nodemgt-runner.exe"
    } else {
        "nodemgt-runner"
    };
    if let Ok(exe) = std::env::current_exe() {
        // cargo test binaries live in target/debug/deps/; sibling build artifacts live in target/debug/.
        if let Some(target_dir) = exe.parent().and_then(|p| p.parent()) {
            let cand = target_dir.join(bin_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Real Rust <-> Go `nodemgt-runner` integration test: exercises `needCSR`, `testOutbound` probe,
/// and live `applyConfig` inbound startup when the compiled Go `nodemgt-runner` binary is present.
#[tokio::test]
async fn test_nodemgt_bridge_with_real_go_runner_when_present() {
    let Some(runner_bin) = find_built_nodemgt_runner() else {
        eprintln!("skipping real Go nodemgt-runner test (binary not built alongside target)");
        return;
    };

    stop_nodemgt_runtime();
    reset_seen_events_for_test();

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    std::fs::write(&cfg_path, "{}").unwrap();

    let calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_ref = calls.clone();
    let sender: RpcSender = Arc::new(move |method: String, params: Value| {
        let store = calls_ref.clone();
        Box::pin(async move {
            store.lock().unwrap().push((method, params));
            Ok(())
        })
    });

    start_nodemgt_runtime_with_binary(
        &runner_bin,
        cfg_path.to_str().unwrap(),
        "127.0.0.1:3478",
        sender,
    )
    .await
    .expect("real Go nodemgt-runner must start cleanly");

    // 1. Exercise needCSR through real certstore.
    let csr_cmd = json!({
        "operation_id": "op-csr-real-1",
        "kind": "needCSR",
        "payload": {
            "domain": "b3-test.example.com",
            "cert_id": "cert-b3-1",
            "dns_names": ["b3-test.example.com"]
        }
    });
    assert!(
        process_v2_event(None, v2::METHOD_NODEMGT_CONTROL, Some(&csr_cmd), "ev-csr-1").await
    );
    {
        let log = calls.lock().unwrap();
        let csr_res = log
            .iter()
            .find(|(m, p)| {
                m == v2::METHOD_NODEMGT_CONTROL_RESULT && p["operation_id"] == "op-csr-real-1"
            })
            .expect("needCSR must produce nodemgt.controlResult");
        assert_eq!(csr_res.1["status"], "applied");
        assert!(
            csr_res.1["csr_pem"]
                .as_str()
                .unwrap_or("")
                .contains("BEGIN CERTIFICATE REQUEST")
        );
    }

    // 2. Exercise async nodemgt.probe (testOutbound) — returns true immediately, reports async result.
    let probe_cmd = json!({
        "operation_id": "op-probe-real-1",
        "kind": "testOutbound",
        "payload": {
            "core": "xray",
            "tag": "nonexistent-outbound",
            "timeout_ms": 1000
        }
    });
    assert!(
        process_v2_event(None, v2::METHOD_NODEMGT_PROBE, Some(&probe_cmd), "ev-probe-1").await
    );
    let mut saw_probe = false;
    for _ in 0..40 {
        {
            let log = calls.lock().unwrap();
            if let Some((_, p)) = log.iter().find(|(m, p)| {
                m == v2::METHOD_NODEMGT_CONTROL_RESULT && p["operation_id"] == "op-probe-real-1"
            }) {
                assert_eq!(p["status"], "failed");
                assert!(!p["error"].as_str().unwrap_or("").is_empty());
                saw_probe = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_probe, "expected async nodemgt.controlResult for testOutbound");

    // 3. Exercise real applyConfig starting a live xray VLESS inbound on an ephemeral local port.
    let free_port = {
        let sock = TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let apply_cmd = json!({
        "operation_id": "op-apply-real-1",
        "kind": "applyConfig",
        "payload": {
            "node_uuid": "node-b3-test",
            "inbounds": [{
                "id": "in-vless-1",
                "core": "xray",
                "listen": "127.0.0.1",
                "port": free_port,
                "protocol": "vless",
                "enabled": true,
                "stream_json": "{\"network\":\"tcp\"}",
                "settings_json": "{}"
            }],
            "outbounds": [],
            "routes": [],
            "users": [{
                "id": "user-b3-1",
                "username": "alice",
                "status": "active",
                "inbound_ids": ["in-vless-1"],
                "credentials": [{
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "enabled": true
                }]
            }]
        }
    });
    assert!(
        process_v2_event(None, v2::METHOD_NODEMGT_CONTROL, Some(&apply_cmd), "ev-apply-1").await
    );
    {
        let log = calls.lock().unwrap();
        let apply_res = log
            .iter()
            .find(|(m, p)| {
                m == v2::METHOD_NODEMGT_CONTROL_RESULT && p["operation_id"] == "op-apply-real-1"
            })
            .expect("applyConfig must produce nodemgt.controlResult");
        assert_eq!(
            apply_res.1["status"], "applied",
            "applyConfig failed: {}",
            apply_res.1
        );
    }

    // Confirm real xray core bound the port!
    tokio::net::TcpStream::connect(("127.0.0.1", free_port))
        .await
        .expect("live xray inbound must accept TCP connections on configured port");

    stop_nodemgt_runtime();
    assert!(!has_active_nodemgt_runtime());
}

#[test]
fn test_b3_audit_fixes_timeouts_and_long_tmpdir_fallback() {
    // P2-1: ready timeout covers geostore primary (60s) + fallback download without killing runner.
    assert!(IPC_READY_TIMEOUT >= Duration::from_secs(180));
    // P2-3: per-connection hello read cap prevents a single silent peer from exhausting 10s budget.
    assert!(IPC_HELLO_READ_TIMEOUT <= Duration::from_secs(2));

    // P3-1: normal TMPDIR stays in place; overly long TMPDIR falls back to /tmp (<100B sun_path).
    let normal = resolve_unix_ipc_dir(Path::new("/tmp"), 42, 0x1234abcd);
    assert_eq!(normal, PathBuf::from("/tmp/lp-nm-42-1234abcd"));

    let long_base = format!("/{}", "a".repeat(90));
    let fallback = resolve_unix_ipc_dir(Path::new(&long_base), 42, 0x1234abcd);
    assert_eq!(fallback, PathBuf::from("/tmp/lp-nm-42-1234abcd"));
    assert!(fallback.join("s").as_os_str().len() < 100);
}

#[cfg(unix)]
#[tokio::test]
async fn test_b3_p2_3_stalled_unauthenticated_client_does_not_starve_handshake() {
    stop_nodemgt_runtime();
    reset_seen_events_for_test();

    let dir = tempfile::tempdir().unwrap();
    let script = r#"
import argparse, json, socket, sys, time

p = argparse.ArgumentParser()
p.add_argument("-ipc-net", dest="ipc_net")
p.add_argument("-ipc-addr", dest="ipc_addr")
p.add_argument("-config", dest="config")
p.add_argument("-udp-probe", dest="udp_probe")
args = p.parse_args()

token = sys.stdin.readline().strip()

# Hold a silent unauthenticated connection open without sending a newline.
stalled = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
stalled.connect(args.ipc_addr)

# Queue the real authenticated connection right behind it.
time.sleep(0.1)
real = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
real.connect(args.ipc_addr)
f = real.makefile("rwb", buffering=0)
f.write((json.dumps({"type": "hello", "token": token}) + "\n").encode())
f.write((json.dumps({"type": "ready"}) + "\n").encode())

while f.readline():
    pass
"#;
    let runner = write_python_mock_runner(dir.path(), script);
    let sender: RpcSender = Arc::new(|_, _| Box::pin(async { Ok(()) }));

    let start = std::time::Instant::now();
    start_nodemgt_runtime_with_binary(&runner, "", "", sender)
        .await
        .expect("real runner must connect after stalled peer times out in 2s");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(6),
        "handshake took too long ({elapsed:?}); stalled peer may have starved accept loop"
    );
    assert!(has_active_nodemgt_runtime());
    stop_nodemgt_runtime();
    assert!(!has_active_nodemgt_runtime());
}

#[cfg(unix)]
#[tokio::test]
async fn test_b3_p2_2_runner_exiting_right_after_ready_leaves_no_stale_handle() {
    stop_nodemgt_runtime();
    reset_seen_events_for_test();

    let dir = tempfile::tempdir().unwrap();
    let script = r#"
import argparse, json, socket, sys

p = argparse.ArgumentParser()
p.add_argument("-ipc-net", dest="ipc_net")
p.add_argument("-ipc-addr", dest="ipc_addr")
p.add_argument("-config", dest="config")
p.add_argument("-udp-probe", dest="udp_probe")
args = p.parse_args()

token = sys.stdin.readline().strip()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(args.ipc_addr)
s.sendall((json.dumps({"type": "hello", "token": token}) + "\n").encode())
s.sendall((json.dumps({"type": "ready"}) + "\n").encode())
s.close()
sys.exit(0)
"#;
    let runner = write_python_mock_runner(dir.path(), script);
    let sender: RpcSender = Arc::new(|_, _| Box::pin(async { Ok(()) }));

    // Repeat several times to exercise both sides of the ready-vs-EOF race window.
    for _ in 0..5 {
        let _ = start_nodemgt_runtime_with_binary(&runner, "", "", sender.clone()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !has_active_nodemgt_runtime(),
            "dead bridge must never remain stranded in ACTIVE_BRIDGE"
        );
    }
}
