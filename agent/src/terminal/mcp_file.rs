use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{mpsc, RwLock, Semaphore};

use super::file_manager::{is_file_message, FileManager, FileRequest, FileResponseWriter};
use super::CancelToken;

pub const MCP_FILE_SESSION_IDLE: Duration = Duration::from_secs(10 * 60);
pub const MCP_FILE_SESSION_MAX: usize = 16;
pub const MCP_FILE_CHUNK_WINDOW: usize = 4;
pub const MCP_FILE_CHUNK_TIMEOUT: Duration = Duration::from_secs(30);

struct McpFileWriter {
    waiters: Mutex<HashMap<String, mpsc::Sender<Value>>>,
}

impl McpFileWriter {
    fn new() -> Self {
        Self {
            waiters: Mutex::new(HashMap::new()),
        }
    }

    fn wait(self: &Arc<Self>, id: &str) -> (mpsc::Receiver<Value>, WaiterGuard) {
        let (tx, rx) = mpsc::channel(4);
        let id_owned = id.to_string();
        self.waiters
            .lock()
            .unwrap()
            .insert(id_owned.clone(), tx.clone());
        let guard = WaiterGuard {
            writer: Arc::clone(self),
            id: id_owned,
            tx,
        };
        (rx, guard)
    }
}

struct WaiterGuard {
    writer: Arc<McpFileWriter>,
    id: String,
    tx: mpsc::Sender<Value>,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        let mut waiters = self.writer.waiters.lock().unwrap();
        if let Some(current) = waiters.get(&self.id) {
            if current.same_channel(&self.tx) {
                waiters.remove(&self.id);
            }
        }
    }
}

impl FileResponseWriter for McpFileWriter {
    fn write_json(&self, value: Value) -> Result<(), String> {
        let id = value
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let tx = self.waiters.lock().unwrap().get(id).cloned();
        if let Some(tx) = tx {
            let _ = tx.try_send(value);
        }
        Ok(())
    }
}

struct McpFileSession {
    rwlock: RwLock<()>,
    manager: Arc<FileManager>,
    writer: Arc<McpFileWriter>,
    last: Mutex<Instant>,
    chunk_slots: Semaphore,
}

static MCP_FILE_SESSIONS: OnceLock<Mutex<HashMap<String, Arc<McpFileSession>>>> = OnceLock::new();
static PRUNER_STARTED: OnceLock<()> = OnceLock::new();

fn sessions_map() -> &'static Mutex<HashMap<String, Arc<McpFileSession>>> {
    MCP_FILE_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ensure_pruner_started() {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        PRUNER_STARTED.get_or_init(|| {
            handle.spawn(prune_mcp_file_sessions());
        });
    }
}

/// Runs one file-manager request, keeping upload/download state for `lease_id`
/// until it is idle, revoked, or expired.
pub async fn execute_mcp_file_for_lease(
    cancel: &CancelToken,
    lease_id: &str,
    payload: &[u8],
) -> Result<Value, String> {
    if payload.is_empty() {
        return Err("invalid file request".to_string());
    }
    #[derive(Deserialize)]
    struct Probe {
        #[serde(default, rename = "type")]
        r#type: String,
        #[serde(default)]
        id: String,
    }
    let probe: Probe =
        serde_json::from_slice(payload).map_err(|_| "invalid file request".to_string())?;
    if probe.id.is_empty() || !is_file_message(&probe.r#type) {
        return Err("invalid file request".to_string());
    }
    if cancel.is_cancelled() {
        return Err("file operation cancelled".to_string());
    }
    ensure_pruner_started();
    let session = get_mcp_file_session(lease_id);
    if probe.r#type == "file.upload.chunk" {
        return execute_mcp_upload_chunk(cancel, &session, payload, &probe.id).await;
    }
    let _write_guard = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("file operation cancelled".to_string()),
        guard = session.rwlock.write() => guard,
    };
    run_mcp_file_locked(cancel, &session, payload, &probe.id).await
}

async fn execute_mcp_upload_chunk(
    cancel: &CancelToken,
    session: &Arc<McpFileSession>,
    payload: &[u8],
    id: &str,
) -> Result<Value, String> {
    let permit = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("file operation cancelled".to_string()),
        res = session.chunk_slots.acquire() => {
            res.map_err(|_| "file operation cancelled".to_string())?
        }
    };
    let read_guard = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("file operation cancelled".to_string()),
        guard = session.rwlock.read() => guard,
    };
    let request: FileRequest =
        serde_json::from_slice(payload).map_err(|_| "invalid file request".to_string())?;
    if request.id.is_empty() {
        return Err("invalid file request".to_string());
    }
    let (rx, _wait_guard) = session.writer.wait(id);
    touch_mcp_file_session(session);
    let mgr = Arc::clone(&session.manager);
    let _ = tokio::task::spawn_blocking(move || mgr.upload_chunk(request)).await;
    // Release read lock & chunk window slot before awaiting completion so parked
    // out-of-order chunks do not block earlier chunks or concurrent list/stat ops.
    drop(read_guard);
    drop(permit);
    wait_mcp_file(cancel, rx).await
}

async fn run_mcp_file_locked(
    cancel: &CancelToken,
    session: &Arc<McpFileSession>,
    payload: &[u8],
    id: &str,
) -> Result<Value, String> {
    if cancel.is_cancelled() {
        return Err("file operation cancelled".to_string());
    }
    touch_mcp_file_session(session);
    let (rx, _wait_guard) = session.writer.wait(id);
    let mgr = Arc::clone(&session.manager);
    let cancel_clone = cancel.clone();
    let payload_owned = payload.to_vec();
    let _ = tokio::task::spawn_blocking(move || {
        mgr.handle_ctx(Some(&cancel_clone), &payload_owned);
    })
    .await;
    wait_mcp_file(cancel, rx).await
}

async fn wait_mcp_file(
    cancel: &CancelToken,
    mut rx: mpsc::Receiver<Value>,
) -> Result<Value, String> {
    let sleep = tokio::time::sleep(MCP_FILE_CHUNK_TIMEOUT);
    tokio::pin!(sleep);
    tokio::select! {
        biased;
        val = rx.recv() => val.ok_or_else(|| "file operation cancelled".to_string()),
        _ = cancel.cancelled() => Err("file operation cancelled".to_string()),
        _ = &mut sleep => Err("file operation timed out".to_string()),
    }
}

fn touch_mcp_file_session(session: &McpFileSession) {
    *session.last.lock().unwrap() = Instant::now();
}

pub fn close_mcp_file_session(lease_id: &str) {
    let key = mcp_file_lease_key(lease_id);
    let removed = sessions_map().lock().unwrap().remove(&key);
    if let Some(session) = removed {
        session.manager.close();
    }
}

fn get_mcp_file_session(lease_id: &str) -> Arc<McpFileSession> {
    let key = mcp_file_lease_key(lease_id);
    let mut map = sessions_map().lock().unwrap();
    if let Some(session) = map.get(&key) {
        *session.last.lock().unwrap() = Instant::now();
        return Arc::clone(session);
    }
    if map.len() >= MCP_FILE_SESSION_MAX {
        drop_oldest_mcp_file_session_locked(&mut map);
    }
    let writer = Arc::new(McpFileWriter::new());
    let session = Arc::new(McpFileSession {
        rwlock: RwLock::new(()),
        manager: FileManager::new_direct(writer.clone()),
        writer,
        last: Mutex::new(Instant::now()),
        chunk_slots: Semaphore::new(MCP_FILE_CHUNK_WINDOW),
    });
    map.insert(key, Arc::clone(&session));
    session
}

fn drop_oldest_mcp_file_session_locked(map: &mut HashMap<String, Arc<McpFileSession>>) {
    let mut oldest: Option<(String, Instant)> = None;
    for (id, session) in map.iter() {
        let last = *session.last.lock().unwrap();
        match oldest {
            None => oldest = Some((id.clone(), last)),
            Some((_, prev)) if last < prev => oldest = Some((id.clone(), last)),
            _ => {}
        }
    }
    if let Some((oldest_id, _)) = oldest {
        if let Some(session) = map.remove(&oldest_id) {
            std::thread::spawn(move || session.manager.close());
        }
    }
}

async fn prune_mcp_file_sessions() {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.tick().await;
    loop {
        interval.tick().await;
        let now = Instant::now();
        let expired: Vec<Arc<FileManager>> = {
            let mut map = sessions_map().lock().unwrap();
            let expired_keys: Vec<String> = map
                .iter()
                .filter_map(|(id, session)| {
                    let last = *session.last.lock().unwrap();
                    if now.saturating_duration_since(last) > MCP_FILE_SESSION_IDLE {
                        Some(id.clone())
                    } else {
                        None
                    }
                })
                .collect();
            let mut managers = Vec::with_capacity(expired_keys.len());
            for key in expired_keys {
                if let Some(session) = map.remove(&key) {
                    managers.push(Arc::clone(&session.manager));
                }
            }
            managers
        };
        for mgr in expired {
            let _ = tokio::task::spawn_blocking(move || mgr.close()).await;
        }
    }
}

fn mcp_file_lease_key(lease_id: &str) -> String {
    let trimmed = lease_id.trim();
    if trimmed.is_empty() {
        "_".to_string()
    } else {
        trimmed.to_string()
    }
}
