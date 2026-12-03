pub mod file_frame;
pub mod file_manager;
pub mod mcp_file;
pub mod shell_plan;

#[cfg(unix)]
mod pty_unix;
#[cfg(windows)]
mod pty_windows;

use std::collections::VecDeque;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch, Notify};
use tokio_tungstenite::tungstenite::Message;

use crate::cmd::flags;
use crate::ws::SafeConn;

use file_manager::{is_file_message, FileManager, FileResponseWriter, FILE_TRANSFER_VERSION};

pub const REMOTE_OUTPUT_QUEUE_SIZE: usize = 32;
pub const REMOTE_PONG_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Cooperative cancellation token usable from both sync blocking I/O and async tasks.
#[derive(Clone)]
pub struct CancelToken {
    tx: Arc<watch::Sender<bool>>,
}

impl CancelToken {
    pub fn new() -> Self {
        let (tx, _) = watch::channel(false);
        Self { tx: Arc::new(tx) }
    }

    pub fn cancel(&self) {
        self.tx.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    pub async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

/// Platform-specific PTY / ConPTY operations.
pub trait Terminal: Send + Sync {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn write(&self, buf: &[u8]) -> io::Result<usize>;
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()>;
    fn close(&self) -> io::Result<()>;
}

pub fn new_terminal() -> Result<Arc<dyn Terminal>, String> {
    #[cfg(unix)]
    {
        pty_unix::new_terminal()
    }
    #[cfg(windows)]
    {
        pty_windows::new_terminal()
    }
}

pub fn filesystem_roots() -> Vec<String> {
    #[cfg(unix)]
    {
        pty_unix::filesystem_roots()
    }
    #[cfg(windows)]
    {
        pty_windows::filesystem_roots()
    }
}

pub fn path_separator() -> &'static str {
    #[cfg(unix)]
    {
        pty_unix::path_separator()
    }
    #[cfg(windows)]
    {
        pty_windows::path_separator()
    }
}

pub(crate) fn is_path_root_extra(cleaned: &Path) -> bool {
    #[cfg(unix)]
    {
        pty_unix::is_path_root_extra(cleaned)
    }
    #[cfg(windows)]
    {
        pty_windows::is_path_root_extra(cleaned)
    }
}

pub fn user_home_directory() -> String {
    #[cfg(unix)]
    let home = pty_unix::user_home_dir();
    #[cfg(windows)]
    let home = pty_windows::user_home_dir();
    home.unwrap_or_else(|| filesystem_roots()[0].clone())
}

pub fn graceful_shutdown(term: &dyn Terminal) {
    for _ in 0..3 {
        if term.write(&[3]).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(200));
    let _ = term.write(&[4]);
    std::thread::sleep(Duration::from_millis(100));
    let _ = term.write(b"exit\n");
    std::thread::sleep(Duration::from_millis(100));
}

/// Filters transient Pong keepalive write errors (timeout/temporary/close-sent)
/// so they do not tear down a healthy remote terminal session.
pub fn ignore_remote_keepalive_write_error(err: Option<&str>) -> Option<String> {
    let msg = err?;
    let lower = msg.to_ascii_lowercase();
    if lower.contains("close sent")
        || lower.contains("sending after closing")
        || lower.contains("timeout")
        || lower.contains("temporary")
    {
        return None;
    }
    Some(msg.to_string())
}

/// Bounded drop-oldest byte chunk queue for decoupling PTY stdout from a slow WebSocket sink.
pub struct RemoteOutputQueue {
    inner: Mutex<RemoteOutputQueueInner>,
    notify: Notify,
}

struct RemoteOutputQueueInner {
    capacity: usize,
    closed: bool,
    chunks: VecDeque<Vec<u8>>,
}

impl RemoteOutputQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(RemoteOutputQueueInner {
                capacity: capacity.max(1),
                closed: false,
                chunks: VecDeque::with_capacity(capacity.max(1)),
            }),
            notify: Notify::new(),
        }
    }

    /// Enqueues a chunk, dropping the oldest queued chunk if full.
    /// Returns `false` if the queue has been closed.
    pub fn enqueue(&self, chunk: Vec<u8>) -> bool {
        if chunk.is_empty() {
            return !self.inner.lock().unwrap().closed;
        }
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.closed {
                return false;
            }
            if inner.chunks.len() >= inner.capacity {
                inner.chunks.pop_front();
            }
            inner.chunks.push_back(chunk);
        }
        self.notify.notify_one();
        true
    }

    pub fn try_pop(&self) -> Option<Vec<u8>> {
        self.inner.lock().unwrap().chunks.pop_front()
    }

    pub async fn pop(&self) -> Option<Vec<u8>> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock().unwrap();
                if let Some(chunk) = inner.chunks.pop_front() {
                    return Some(chunk);
                }
                if inner.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    pub fn close(&self) {
        self.inner.lock().unwrap().closed = true;
        self.notify.notify_waiters();
    }
}

enum RemoteOutFrame {
    Json(Value),
    Binary(Vec<u8>),
}

type RemoteOutMsg = (
    RemoteOutFrame,
    Option<std::sync::mpsc::SyncSender<Result<(), String>>>,
);

/// Non-panicking FIFO response writer for remote WebSocket sessions.
/// Safe to call from both Tokio worker tasks (non-blocking enqueue, never calls `block_on`)
/// and dedicated OS worker/download threads (synchronous ack backpressure + error propagation).
pub struct RemoteWriter {
    tx: mpsc::UnboundedSender<RemoteOutMsg>,
}

impl RemoteWriter {
    pub fn spawn(conn: SafeConn, done: CancelToken) -> (Arc<Self>, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = mpsc::unbounded_channel::<RemoteOutMsg>();
        let task = tokio::spawn(async move {
            loop {
                let next = tokio::select! {
                    biased;
                    _ = done.cancelled() => break,
                    msg = rx.recv() => msg,
                };
                let Some((frame, ack)) = next else {
                    break;
                };
                let res = match frame {
                    RemoteOutFrame::Json(value) => conn.write_json(&value).await,
                    RemoteOutFrame::Binary(data) => conn.write_binary(data).await,
                };
                if let Some(reply) = ack {
                    let _ = reply.send(res);
                }
            }
        });
        (Arc::new(Self { tx }), task)
    }

    fn send_frame(&self, frame: RemoteOutFrame) -> Result<(), String> {
        // Never block inside a Tokio runtime thread (reader_task calls enqueue/enqueue_file_frame).
        if tokio::runtime::Handle::try_current().is_ok() {
            return self
                .tx
                .send((frame, None))
                .map_err(|_| "remote writer closed".to_string());
        }
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        self.tx
            .send((frame, Some(ack_tx)))
            .map_err(|_| "remote writer closed".to_string())?;
        ack_rx
            .recv()
            .unwrap_or_else(|_| Err("remote writer closed".to_string()))
    }
}

impl FileResponseWriter for RemoteWriter {
    fn write_json(&self, value: Value) -> Result<(), String> {
        self.send_frame(RemoteOutFrame::Json(value))
    }

    fn write_binary(&self, data: Vec<u8>) -> Result<(), String> {
        self.send_frame(RemoteOutFrame::Binary(data))
    }

    fn supports_binary(&self) -> bool {
        true
    }
}

pub async fn start_remote_session(conn: SafeConn) {
    conn.set_ignore_ping_flush_timeout(true);
    if !flags::remote_control_enabled() {
        let _ = conn
            .write_json(&json!({
                "type": "remote.error",
                "message": "Remote control is disabled on this agent",
            }))
            .await;
        return;
    }

    let term = match tokio::task::spawn_blocking(new_terminal).await {
        Ok(Ok(t)) => t,
        Ok(Err(err)) => {
            let _ = conn
                .write_json(&json!({
                    "type": "remote.error",
                    "message": format!("Failed to start terminal: {err}"),
                }))
                .await;
            return;
        }
        Err(err) => {
            let _ = conn
                .write_json(&json!({
                    "type": "remote.error",
                    "message": format!("Failed to start terminal: {err}"),
                }))
                .await;
            return;
        }
    };

    start_remote_session_with_terminal(conn, term).await;
}

pub async fn start_remote_session_with_terminal(conn: SafeConn, term: Arc<dyn Terminal>) {
    conn.set_ignore_ping_flush_timeout(true);
    let done = CancelToken::new();
    let (writer, file_writer_task) = RemoteWriter::spawn(conn.clone(), done.clone());
    let manager = FileManager::new(writer);
    let output_queue = Arc::new(RemoteOutputQueue::new(REMOTE_OUTPUT_QUEUE_SIZE));
    let (err_tx, mut err_rx) = mpsc::channel::<String>(4);

    let _ = conn
        .write_json(&json!({
            "type": "remote.ready",
            "roots": filesystem_roots(),
            "home": user_home_directory(),
            "separator": path_separator(),
            "file_transfer": FILE_TRANSFER_VERSION,
        }))
        .await;

    // 1. PTY stdout reader thread -> bounded drop-oldest queue
    {
        let term = Arc::clone(&term);
        let queue = Arc::clone(&output_queue);
        let done = done.clone();
        let err_tx = err_tx.clone();
        let _ = std::thread::Builder::new()
            .name("lite-pty-reader".to_string())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    if done.is_cancelled() {
                        return;
                    }
                    match term.read(&mut buf) {
                        Ok(0) => {
                            let _ = err_tx.try_send("pty EOF".to_string());
                            return;
                        }
                        Ok(n) => {
                            if !queue.enqueue(buf[..n].to_vec()) {
                                return;
                            }
                        }
                        Err(err) => {
                            let _ = err_tx.try_send(err.to_string());
                            return;
                        }
                    }
                }
            });
    }

    // 2. Output queue drainer -> WebSocket binary frames
    let writer_task = {
        let conn = conn.clone();
        let queue = Arc::clone(&output_queue);
        let done = done.clone();
        let err_tx = err_tx.clone();
        tokio::spawn(async move {
            loop {
                let chunk = tokio::select! {
                    biased;
                    _ = done.cancelled() => return,
                    c = queue.pop() => match c {
                        Some(c) => c,
                        None => return,
                    }
                };
                if let Err(err) = conn.write_binary(chunk).await {
                    let _ = err_tx.try_send(err);
                    return;
                }
            }
        })
    };

    // 3. WebSocket incoming reader -> PTY input / resize / heartbeat / file manager
    let reader_task = {
        let conn = conn.clone();
        let term = Arc::clone(&term);
        let manager = Arc::clone(&manager);
        let err_tx = err_tx.clone();
        tokio::spawn(async move {
            #[derive(Deserialize)]
            struct CommandMessage {
                #[serde(default, rename = "type")]
                r#type: String,
                #[serde(default)]
                cols: i32,
                #[serde(default)]
                rows: i32,
            }
            loop {
                let msg = match conn.read_message().await {
                    Ok(m) => m,
                    Err(err) => {
                        let _ = err_tx.try_send(err);
                        return;
                    }
                };
                match msg {
                    Message::Binary(payload) => {
                        if manager.enqueue_file_frame(&payload) {
                            continue;
                        }
                        let term = Arc::clone(&term);
                        let bytes = payload.to_vec();
                        let write_res = tokio::task::spawn_blocking(move || term.write(&bytes)).await;
                        match write_res {
                            Ok(Ok(_)) => {}
                            Ok(Err(err)) => {
                                let _ = err_tx.try_send(err.to_string());
                                return;
                            }
                            Err(err) => {
                                let _ = err_tx.try_send(err.to_string());
                                return;
                            }
                        }
                    }
                    Message::Text(text) => {
                        let Ok(cmd) = serde_json::from_str::<CommandMessage>(&text) else {
                            continue;
                        };
                        match cmd.r#type.as_str() {
                            "resize" => {
                                if cmd.cols > 0 && cmd.rows > 0 {
                                    let _ = term.resize(
                                        cmd.cols.min(u16::MAX as i32) as u16,
                                        cmd.rows.min(u16::MAX as i32) as u16,
                                    );
                                }
                            }
                            "heartbeat" => {
                                let _ = conn.write_json(&json!({"type": "heartbeat"})).await;
                            }
                            other if is_file_message(other) => {
                                manager.enqueue(text.as_bytes());
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        })
    };

    let _ = err_rx.recv().await;

    done.cancel();
    output_queue.close();
    writer_task.abort();
    reader_task.abort();
    file_writer_task.abort();
    let _ = tokio::task::spawn_blocking(move || {
        manager.close();
        graceful_shutdown(&*term);
        let _ = term.close();
    })
    .await;
}
