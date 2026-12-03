use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

use crate::cmd::flags;
use crate::protocol::v2;
use crate::server::v2_http;

const IPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const IPC_HELLO_READ_TIMEOUT: Duration = Duration::from_secs(2);
pub const IPC_READY_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_HELLO_LINE_BYTES: u64 = 4096;

pub type RpcFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;
pub type RpcSender = Arc<dyn Fn(String, Value) -> RpcFuture + Send + Sync>;

#[derive(Debug, Serialize, Deserialize)]
struct IpcFrame {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

struct ChildHandle {
    child: Child,
    // Kept open for the child's lifetime; closing/parent exit triggers immediate EOF exit in runner.
    _stdin: Option<ChildStdin>,
}

impl ChildHandle {
    fn terminate(&mut self) {
        self._stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ChildHandle {
    fn drop(&mut self) {
        self.terminate();
    }
}

pub struct NodemgtBridge {
    generation: u64,
    write_tx: Mutex<Option<mpsc::UnboundedSender<String>>>,
    pending_controls: Arc<Mutex<HashMap<u64, oneshot::Sender<bool>>>>,
    next_id: AtomicU64,
    child: Mutex<Option<ChildHandle>>,
}

static ACTIVE_BRIDGE: OnceLock<Mutex<Option<Arc<NodemgtBridge>>>> = OnceLock::new();
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn active_bridge_slot() -> &'static Mutex<Option<Arc<NodemgtBridge>>> {
    ACTIVE_BRIDGE.get_or_init(|| Mutex::new(None))
}

fn default_rpc_sender() -> RpcSender {
    Arc::new(|method: String, params: Value| {
        Box::pin(async move {
            let req = v2::Request {
                jsonrpc: v2::VERSION.to_string(),
                method: method.clone(),
                params: Some(params),
                id: Some(Value::String(method)),
            };
            v2_http::post_v2_rpc(&req).await.map_err(|e| e.to_string())
        })
    })
}

pub fn resolve_nodemgt_runner_binary() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "nodemgt-runner.exe"
    } else {
        "nodemgt-runner"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let direct = dir.join(bin_name);
            if direct.is_file() {
                return Some(direct);
            }
        }
        if let Ok(canon) = fs::canonicalize(&exe) {
            if let Some(dir) = canon.parent() {
                let sibling = dir.join(bin_name);
                if sibling.is_file() {
                    return Some(sibling);
                }
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(bin_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub async fn start_nodemgt_runtime(config_file: &str) {
    let Some(runner_bin) = resolve_nodemgt_runner_binary() else {
        eprintln!("nodemgt runtime: nodemgt-runner binary not found alongside Lite-Plus-agent");
        return;
    };
    let udp_probe = flags::udp_probe();
    match start_nodemgt_runtime_with_binary(&runner_bin, config_file, &udp_probe, default_rpc_sender()).await {
        Ok(_) => {}
        Err(err) => {
            eprintln!("nodemgt runtime: {err}");
        }
    }
}

pub async fn start_nodemgt_runtime_with_binary(
    runner_bin: &Path,
    config_file: &str,
    udp_probe: &str,
    rpc_sender: RpcSender,
) -> Result<Arc<NodemgtBridge>, String> {
    let bridge = NodemgtBridge::start(runner_bin, config_file, udp_probe, rpc_sender).await?;
    let prev = {
        let mut slot = active_bridge_slot().lock().unwrap();
        if bridge.write_tx.lock().unwrap().is_none() {
            drop(slot);
            bridge.shutdown();
            return Err("nodemgt-runner exited right after ready".to_string());
        }
        slot.replace(bridge.clone())
    };
    if let Some(old) = prev {
        old.shutdown();
    }
    Ok(bridge)
}

pub fn stop_nodemgt_runtime() {
    let prev = active_bridge_slot().lock().unwrap().take();
    if let Some(bridge) = prev {
        bridge.shutdown();
    }
}

pub fn has_active_nodemgt_runtime() -> bool {
    active_bridge_slot().lock().unwrap().is_some()
}

pub async fn nodemgt_handle_control(params: Option<&Value>, event_id: &str) -> Option<bool> {
    let bridge = active_bridge_slot().lock().unwrap().clone()?;
    bridge.handle_control(params, event_id).await
}

fn clear_bridge_if_matching(generation: u64) {
    let mut slot = active_bridge_slot().lock().unwrap();
    if slot
        .as_ref()
        .is_some_and(|b| b.generation == generation)
    {
        slot.take();
    }
}

fn generate_auth_token() -> String {
    let bytes: [u8; 32] = rand::random();
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

type BoxedRead = Box<dyn AsyncRead + Send + Unpin>;
type BoxedWrite = Box<dyn AsyncWrite + Send + Unpin>;

#[cfg(unix)]
struct IpcEndpoint {
    listener: tokio::net::UnixListener,
    net: &'static str,
    addr: String,
    sock_path: PathBuf,
    dir_path: PathBuf,
}

#[cfg(unix)]
impl Drop for IpcEndpoint {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.sock_path);
        let _ = fs::remove_dir(&self.dir_path);
    }
}

/// Resolves the private Unix IPC directory, falling back to `/tmp` if a custom
/// `$TMPDIR` would push `<dir>/s` near the 104-byte BSD/macOS `sun_path` limit.
pub fn resolve_unix_ipc_dir(base_tmp: &Path, pid: u32, suffix: u32) -> PathBuf {
    let name = format!("lp-nm-{pid}-{suffix:08x}");
    let candidate = base_tmp.join(&name);
    if candidate.join("s").as_os_str().len() >= 100 {
        PathBuf::from("/tmp").join(name)
    } else {
        candidate
    }
}

#[cfg(unix)]
async fn bind_ipc_endpoint() -> Result<IpcEndpoint, String> {
    use std::os::unix::fs::PermissionsExt;

    let suffix: u32 = rand::random();
    let dir_path = resolve_unix_ipc_dir(&std::env::temp_dir(), std::process::id(), suffix);
    fs::create_dir_all(&dir_path).map_err(|e| format!("create ipc dir: {e}"))?;
    fs::set_permissions(&dir_path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod ipc dir: {e}"))?;

    let sock_path = dir_path.join("s");
    let listener = tokio::net::UnixListener::bind(&sock_path).map_err(|e| {
        let _ = fs::remove_dir(&dir_path);
        format!("bind unix ipc socket: {e}")
    })?;
    if let Err(e) = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(&sock_path);
        let _ = fs::remove_dir(&dir_path);
        return Err(format!("chmod unix ipc socket: {e}"));
    }
    let addr = sock_path.to_string_lossy().into_owned();
    Ok(IpcEndpoint {
        listener,
        net: "unix",
        addr,
        sock_path,
        dir_path,
    })
}

#[cfg(unix)]
async fn accept_ipc_stream(ep: &IpcEndpoint) -> Result<(BoxedRead, BoxedWrite), String> {
    let (stream, _) = ep
        .listener
        .accept()
        .await
        .map_err(|e| format!("accept unix ipc: {e}"))?;
    let (r, w) = stream.into_split();
    Ok((Box::new(r), Box::new(w)))
}

#[cfg(not(unix))]
struct IpcEndpoint {
    listener: tokio::net::TcpListener,
    net: &'static str,
    addr: String,
}

#[cfg(not(unix))]
async fn bind_ipc_endpoint() -> Result<IpcEndpoint, String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind tcp ipc socket: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("ipc local addr: {e}"))?
        .to_string();
    Ok(IpcEndpoint {
        listener,
        net: "tcp",
        addr,
    })
}

#[cfg(not(unix))]
async fn accept_ipc_stream(ep: &IpcEndpoint) -> Result<(BoxedRead, BoxedWrite), String> {
    let (stream, _) = ep
        .listener
        .accept()
        .await
        .map_err(|e| format!("accept tcp ipc: {e}"))?;
    let _ = stream.set_nodelay(true);
    let (r, w) = stream.into_split();
    Ok((Box::new(r), Box::new(w)))
}

async fn accept_authenticated_runner(
    ep: IpcEndpoint,
    expected_token: &str,
    child: &mut ChildHandle,
) -> Result<(BufReader<BoxedRead>, BoxedWrite), String> {
    let deadline = Instant::now() + IPC_CONNECT_TIMEOUT;
    loop {
        if let Ok(Some(status)) = child.child.try_wait() {
            return Err(format!("nodemgt-runner exited early with {status}"));
        }
        let Some(remain) = deadline.checked_duration_since(Instant::now()) else {
            return Err("timed out waiting for nodemgt-runner IPC handshake".to_string());
        };
        let accept_res = tokio::time::timeout(remain.min(Duration::from_millis(250)), accept_ipc_stream(&ep)).await;
        let (read_half, write_half) = match accept_res {
            Err(_) => continue,
            Ok(Err(e)) => return Err(e),
            Ok(Ok(pair)) => pair,
        };

        let Some(hello_remain) = deadline.checked_duration_since(Instant::now()) else {
            return Err("timed out waiting for nodemgt-runner hello".to_string());
        };
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let read_res = tokio::time::timeout(hello_remain.min(IPC_HELLO_READ_TIMEOUT), async {
            let mut limited = (&mut reader).take(MAX_HELLO_LINE_BYTES);
            limited.read_line(&mut line).await
        })
        .await;
        match read_res {
            Ok(Ok(n)) if n > 0 => {
                if let Ok(frame) = serde_json::from_str::<IpcFrame>(&line) {
                    if frame.kind == "hello"
                        && frame
                            .token
                            .as_deref()
                            .is_some_and(|tok| ct_eq(tok.as_bytes(), expected_token.as_bytes()))
                    {
                        // Drop listener (and unlink Unix socket) immediately after authenticated attach.
                        drop(ep);
                        return Ok((reader, write_half));
                    }
                }
            }
            _ => {}
        }
    }
}

impl NodemgtBridge {
    pub async fn start(
        runner_bin: &Path,
        config_file: &str,
        udp_probe: &str,
        rpc_sender: RpcSender,
    ) -> Result<Arc<Self>, String> {
        let ep = bind_ipc_endpoint().await?;
        let token = generate_auth_token();

        let mut cmd = Command::new(runner_bin);
        cmd.args([
            "-ipc-net",
            ep.net,
            "-ipc-addr",
            &ep.addr,
            "-config",
            config_file,
            "-udp-probe",
            udp_probe,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", runner_bin.display()))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "nodemgt-runner stdin unavailable".to_string())?;
        if let Err(e) = writeln!(stdin, "{token}").and_then(|_| stdin.flush()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("write auth token to nodemgt-runner stdin: {e}"));
        }

        let mut child_handle = ChildHandle {
            child,
            _stdin: Some(stdin),
        };
        let (reader, mut write_half) =
            accept_authenticated_runner(ep, &token, &mut child_handle).await?;

        let (write_tx, mut write_rx) = mpsc::unbounded_channel::<String>();
        let writer_tx_for_reader = write_tx.clone();
        let pending_controls: Arc<Mutex<HashMap<u64, oneshot::Sender<bool>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);

        let bridge = Arc::new(Self {
            generation,
            write_tx: Mutex::new(Some(write_tx)),
            pending_controls: pending_controls.clone(),
            next_id: AtomicU64::new(1),
            child: Mutex::new(Some(child_handle)),
        });

        tokio::spawn(async move {
            while let Some(line) = write_rx.recv().await {
                if write_half.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
            }
            let _ = write_half.shutdown().await;
        });

        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();
        let bridge_weak = Arc::downgrade(&bridge);
        tokio::spawn(async move {
            let mut reader = reader;
            let mut ready_tx = Some(ready_tx);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let Ok(frame) = serde_json::from_str::<IpcFrame>(&line) else {
                            continue;
                        };
                        match frame.kind.as_str() {
                            "ready" => {
                                if let Some(tx) = ready_tx.take() {
                                    let err = frame.error.unwrap_or_default();
                                    if err.is_empty() {
                                        let _ = tx.send(Ok(()));
                                    } else {
                                        let _ = tx.send(Err(err));
                                    }
                                }
                            }
                            "control_resp" => {
                                if let Some(id) = frame.id {
                                    if let Some(tx) =
                                        pending_controls.lock().unwrap().remove(&id)
                                    {
                                        let _ = tx.send(frame.handled.unwrap_or(false));
                                    }
                                }
                            }
                            "rpc" => {
                                let id = frame.id.unwrap_or(0);
                                let method = frame.method.unwrap_or_default();
                                let params = frame.params.unwrap_or(Value::Null);
                                let sender = rpc_sender.clone();
                                let tx = writer_tx_for_reader.clone();
                                tokio::spawn(async move {
                                    let err_msg = match sender(method, params).await {
                                        Ok(()) => String::new(),
                                        Err(e) => e,
                                    };
                                    let resp = IpcFrame {
                                        kind: "rpc_resp".to_string(),
                                        id: Some(id),
                                        token: None,
                                        method: None,
                                        event_id: None,
                                        params: None,
                                        handled: None,
                                        error: if err_msg.is_empty() {
                                            None
                                        } else {
                                            Some(err_msg)
                                        },
                                    };
                                    if let Ok(mut raw) = serde_json::to_string(&resp) {
                                        raw.push('\n');
                                        let _ = tx.send(raw);
                                    }
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }

            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err("nodemgt-runner exited before becoming ready".to_string()));
            }
            pending_controls.lock().unwrap().clear();
            if let Some(b) = bridge_weak.upgrade() {
                // Clear write_tx before active_bridge_slot so start_nodemgt_runtime_with_binary
                // cannot strand a dead bridge in ACTIVE_BRIDGE.
                b.write_tx.lock().unwrap().take();
                clear_bridge_if_matching(generation);
                if let Some(mut ch) = b.child.lock().unwrap().take() {
                    let _ = tokio::task::spawn_blocking(move || ch.terminate());
                }
            } else {
                clear_bridge_if_matching(generation);
            }
        });

        match tokio::time::timeout(IPC_READY_TIMEOUT, ready_rx).await {
            Ok(Ok(Ok(()))) => Ok(bridge),
            Ok(Ok(Err(err))) => {
                bridge.shutdown();
                Err(err)
            }
            Ok(Err(_)) => {
                bridge.shutdown();
                Err("nodemgt-runner exited before ready".to_string())
            }
            Err(_) => {
                bridge.shutdown();
                Err("timed out waiting for nodemgt-runner ready".to_string())
            }
        }
    }

    pub async fn handle_control(&self, params: Option<&Value>, event_id: &str) -> Option<bool> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = IpcFrame {
            kind: "control".to_string(),
            id: Some(id),
            token: None,
            method: None,
            event_id: if event_id.is_empty() {
                None
            } else {
                Some(event_id.to_string())
            },
            params: params.cloned(),
            handled: None,
            error: None,
        };
        let mut raw = serde_json::to_string(&frame).ok()?;
        raw.push('\n');

        let (tx, rx) = oneshot::channel();
        self.pending_controls.lock().unwrap().insert(id, tx);

        let send_ok = self
            .write_tx
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|w| w.send(raw).is_ok());
        if !send_ok {
            self.pending_controls.lock().unwrap().remove(&id);
            return None;
        }

        match rx.await {
            Ok(handled) => Some(handled),
            Err(_) => {
                self.pending_controls.lock().unwrap().remove(&id);
                None
            }
        }
    }

    pub fn shutdown(&self) {
        self.write_tx.lock().unwrap().take();
        self.pending_controls.lock().unwrap().clear();
        clear_bridge_if_matching(self.generation);
        if let Some(mut ch) = self.child.lock().unwrap().take() {
            ch.terminate();
        }
    }
}
