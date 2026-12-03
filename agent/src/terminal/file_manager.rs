use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::UNIX_EPOCH;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::file_frame::{encode_download_frame, parse_upload_frame};
use super::{
    filesystem_roots, is_path_root_extra, path_separator, user_home_directory, CancelToken,
};

pub const MAX_FILE_TRANSFER_SIZE: i64 = 2 << 30;
pub const MAX_FILE_CHUNK_SIZE: usize = 1 << 20;
pub const DOWNLOAD_CHUNK_SIZE: usize = 256 << 10;
pub const BINARY_DOWNLOAD_CHUNK_SIZE: usize = 1 << 20;
pub const MAX_CONCURRENT_UPLOADS: usize = 2;
pub const MAX_CONCURRENT_DOWNLOADS: usize = 2;
pub const MAX_PENDING_UPLOAD_CHUNKS: usize = 8;
pub const FILE_TRANSFER_VERSION: i32 = 2;

pub const DEFAULT_FILE_WORKER_COUNT: usize = 2;
pub const DEFAULT_FILE_QUEUE_SIZE: usize = 8;
pub const DEFAULT_MAX_LIST_JSON_BYTES: usize = (2 << 20) - (128 << 10);

pub trait FileResponseWriter: Send + Sync {
    fn write_json(&self, value: Value) -> Result<(), String>;
    fn write_binary(&self, _data: Vec<u8>) -> Result<(), String> {
        Err("binary frames unsupported".to_string())
    }
    fn supports_binary(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileRequest {
    #[serde(default, rename = "type")]
    pub r#type: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub upload_id: String,
    #[serde(default)]
    pub data: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub binary: bool,
    #[serde(default)]
    pub offset: Option<i64>,
    #[serde(default)]
    pub limit: i64,
    #[serde(default)]
    pub encoding: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub max_bytes: i64,
    #[serde(default)]
    pub download_id: String,
}

fn file_request_offset(request: &FileRequest) -> i64 {
    match request.offset {
        Some(v) if v >= 0 => v,
        _ => 0,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub size: i64,
    pub mode: String,
    pub modified_at: String,
    pub directory: bool,
    pub symlink: bool,
    pub hidden: bool,
    pub protected: bool,
}

struct ParkedUploadChunk {
    request: FileRequest,
    data: Vec<u8>,
}

struct UploadState {
    file: Option<File>,
    temp_path: PathBuf,
    target: String,
    expected: i64,
    received: i64,
    overwrite: bool,
    hasher: Sha256,
    pending: HashMap<i64, ParkedUploadChunk>,
}

struct UploadChunkResult {
    request: FileRequest,
    received: i64,
    err: Option<String>,
}

struct DownloadHandle {
    file: File,
    path: String,
    size: i64,
}

enum FileTask {
    Json(Vec<u8>),
    Upload { request: FileRequest, data: Vec<u8> },
}

struct FileManagerState {
    uploads: HashMap<String, Arc<Mutex<UploadState>>>,
    downloads: HashMap<String, Arc<Mutex<DownloadHandle>>>,
    closed: bool,
    upload_count: usize,
    reserved_upload_bytes: i64,
    active_downloads: usize,
    jobs_tx: Option<mpsc::SyncSender<FileTask>>,
}

pub struct FileManager {
    writer: Arc<dyn FileResponseWriter>,
    cancel: CancelToken,
    state: Mutex<FileManagerState>,
    before_handle: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    max_list_json_bytes: AtomicUsize,
}

impl FileManager {
    pub fn new(writer: Arc<dyn FileResponseWriter>) -> Arc<Self> {
        Self::new_with_limits(writer, DEFAULT_FILE_WORKER_COUNT, DEFAULT_FILE_QUEUE_SIZE)
    }

    pub fn new_direct(writer: Arc<dyn FileResponseWriter>) -> Arc<Self> {
        Arc::new(Self {
            writer,
            cancel: CancelToken::new(),
            state: Mutex::new(FileManagerState {
                uploads: HashMap::new(),
                downloads: HashMap::new(),
                closed: false,
                upload_count: 0,
                reserved_upload_bytes: 0,
                active_downloads: 0,
                jobs_tx: None,
            }),
            before_handle: Mutex::new(None),
            max_list_json_bytes: AtomicUsize::new(DEFAULT_MAX_LIST_JSON_BYTES),
        })
    }

    pub fn new_with_limits(
        writer: Arc<dyn FileResponseWriter>,
        worker_count: usize,
        queue_size: usize,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<FileTask>(queue_size.max(1));
        let shared_rx = Arc::new(Mutex::new(rx));
        let manager = Arc::new(Self {
            writer,
            cancel: CancelToken::new(),
            state: Mutex::new(FileManagerState {
                uploads: HashMap::new(),
                downloads: HashMap::new(),
                closed: false,
                upload_count: 0,
                reserved_upload_bytes: 0,
                active_downloads: 0,
                jobs_tx: Some(tx),
            }),
            before_handle: Mutex::new(None),
            max_list_json_bytes: AtomicUsize::new(DEFAULT_MAX_LIST_JSON_BYTES),
        });
        for _ in 0..worker_count.max(1) {
            let mgr = Arc::clone(&manager);
            let rx = Arc::clone(&shared_rx);
            let _ = std::thread::Builder::new()
                .name("lite-file-worker".to_string())
                .spawn(move || mgr.worker_loop(rx));
        }
        manager
    }

    pub fn set_before_handle_for_test(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.before_handle.lock().unwrap() = hook;
    }

    pub fn set_max_list_json_bytes_for_test(&self, limit: usize) {
        self.max_list_json_bytes.store(limit, Ordering::Relaxed);
    }

    pub fn close(&self) {
        self.cancel.cancel();
        let (uploads, downloads) = {
            let mut st = self.state.lock().unwrap();
            st.closed = true;
            st.jobs_tx.take();
            let uploads = std::mem::take(&mut st.uploads);
            let downloads = std::mem::take(&mut st.downloads);
            st.upload_count = 0;
            st.reserved_upload_bytes = 0;
            st.active_downloads = 0;
            (uploads, downloads)
        };
        for (_, upload) in uploads {
            let mut u = upload.lock().unwrap();
            u.file.take();
            let _ = fs::remove_file(&u.temp_path);
        }
        for (_, handle) in downloads {
            drop(handle);
        }
    }

    fn worker_loop(self: Arc<Self>, rx: Arc<Mutex<mpsc::Receiver<FileTask>>>) {
        loop {
            if self.cancel.is_cancelled() {
                return;
            }
            let task = {
                let guard = rx.lock().unwrap();
                guard.recv()
            };
            let Ok(task) = task else {
                return;
            };
            if self.cancel.is_cancelled() {
                return;
            }
            if let Some(hook) = self.before_handle.lock().unwrap().clone() {
                hook();
            }
            match task {
                FileTask::Upload { request, data } => {
                    self.upload_chunk_bytes(request, &data);
                }
                FileTask::Json(payload) => {
                    self.handle_ctx(Some(&self.cancel), &payload);
                }
            }
        }
    }

    pub fn enqueue(&self, payload: &[u8]) {
        self.submit(FileTask::Json(payload.to_vec()));
    }

    pub fn enqueue_file_frame(&self, payload: &[u8]) -> bool {
        let Some(frame) = parse_upload_frame(payload) else {
            return false;
        };
        if frame.offset > MAX_FILE_TRANSFER_SIZE as u64 || frame.offset > i64::MAX as u64 {
            self.respond(
                &FileRequest {
                    r#type: "file.upload.chunk".to_string(),
                    id: frame.request_id,
                    ..Default::default()
                },
                None,
                Some("upload chunk offset mismatch"),
            );
            return true;
        }
        let request = FileRequest {
            r#type: "file.upload.chunk".to_string(),
            id: frame.request_id,
            upload_id: frame.upload_id,
            offset: Some(frame.offset as i64),
            ..Default::default()
        };
        self.submit(FileTask::Upload {
            request,
            data: frame.payload,
        });
        true
    }

    fn submit(&self, task: FileTask) {
        let tx = {
            let st = self.state.lock().unwrap();
            if st.closed {
                return;
            }
            st.jobs_tx.clone()
        };
        let Some(tx) = tx else {
            return;
        };
        if let Err(err) = tx.try_send(task) {
            match err {
                mpsc::TrySendError::Full(rejected) => {
                    let request = match rejected {
                        FileTask::Upload { request, .. } => request,
                        FileTask::Json(raw) => serde_json::from_slice(&raw).unwrap_or_default(),
                    };
                    self.respond(&request, None, Some("file manager is busy"));
                }
                mpsc::TrySendError::Disconnected(_) => {}
            }
        }
    }

    pub fn handle(self: &Arc<Self>, payload: &[u8]) {
        self.handle_ctx(Some(&self.cancel), payload);
    }

    pub fn handle_ctx(self: &Arc<Self>, op_cancel: Option<&CancelToken>, payload: &[u8]) {
        let active_cancel = op_cancel.unwrap_or(&self.cancel);
        if active_cancel.is_cancelled() {
            let probe: FileRequest = serde_json::from_slice(payload).unwrap_or_default();
            self.respond(&probe, None, Some("context canceled"));
            return;
        }
        let request: FileRequest = match serde_json::from_slice(payload) {
            Ok(req) => req,
            Err(_) => {
                self.respond(&FileRequest::default(), None, Some("invalid file request"));
                return;
            }
        };
        if request.id.is_empty() {
            self.respond(&request, None, Some("invalid file request"));
            return;
        }
        match request.r#type.as_str() {
            "file.list" => self.list(&request),
            "file.roots" => self.roots(&request),
            "file.stat" => self.stat(&request),
            "file.read" => self.read(&request),
            "file.write" => self.write(&request, active_cancel),
            "file.mkdir" => self.mkdir(&request),
            "file.create" => self.create(&request),
            "file.rename" => self.rename(&request),
            "file.copy" => self.copy(&request, active_cancel),
            "file.delete" => self.remove(&request, active_cancel),
            "file.upload.start" => self.start_upload(&request),
            "file.upload.chunk" => self.upload_chunk(request),
            "file.upload.finish" => self.finish_upload(&request),
            "file.upload.cancel" => self.cancel_upload(&request),
            "file.download" => {
                if !self.try_begin_download() {
                    let _ = self.writer.write_json(json!({
                        "type": "file.download.error",
                        "id": request.id,
                        "error": "too many concurrent downloads",
                    }));
                    return;
                }
                let mgr = Arc::clone(self);
                let _ = std::thread::Builder::new()
                    .name("lite-file-download".to_string())
                    .spawn(move || {
                        mgr.download(&request);
                        mgr.end_download();
                    });
            }
            "file.download.begin" => self.begin_download_handle(&request),
            "file.download.read" => self.read_download_handle(&request),
            "file.download.close" => self.close_download_handle(&request),
            _ => self.respond(&request, None, Some("unsupported file operation")),
        }
    }

    pub fn respond(&self, request: &FileRequest, data: Option<Value>, err: Option<&str>) {
        let mut response = Map::new();
        response.insert("type".to_string(), json!("file.response"));
        response.insert("id".to_string(), json!(request.id));
        response.insert("operation".to_string(), json!(request.r#type));
        response.insert("ok".to_string(), json!(err.is_none()));
        if let Some(d) = data {
            response.insert("data".to_string(), d);
        }
        if let Some(e) = err {
            response.insert("error".to_string(), json!(e));
        }
        let _ = self.writer.write_json(Value::Object(response));
    }

    pub fn list(&self, request: &FileRequest) {
        let path = match normalize_file_path(&request.path) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        let entries = match fs::read_dir(&path) {
            Ok(e) => e,
            Err(err) => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
        };
        let mut result = Vec::new();
        for item in entries.flatten() {
            let Ok(meta) = item.metadata() else {
                continue;
            };
            let name = item.file_name().to_string_lossy().into_owned();
            let full_path = Path::new(&path).join(&name).to_string_lossy().into_owned();
            let ft = item.file_type().ok();
            let is_symlink = ft
                .as_ref()
                .map(|t| t.is_symlink())
                .unwrap_or_else(|| meta.file_type().is_symlink());
            let is_dir = ft
                .as_ref()
                .map(|t| t.is_dir())
                .unwrap_or_else(|| meta.is_dir());
            result.push(FileEntry {
                hidden: name.starts_with('.'),
                name,
                path: full_path,
                size: meta.len() as i64,
                mode: format_file_mode(&meta),
                modified_at: format_mod_time(&meta),
                directory: is_dir,
                symlink: is_symlink,
                protected: false,
            });
        }
        result.sort_by(|left, right| {
            if left.directory != right.directory {
                return right.directory.cmp(&left.directory);
            }
            left.name.to_lowercase().cmp(&right.name.to_lowercase())
        });
        let total = result.len();
        let offset = (file_request_offset(request) as usize).min(total);
        let mut page = result[offset..].to_vec();
        if request.limit > 0 && (request.limit as usize) < page.len() {
            page.truncate(request.limit as usize);
        }
        let parent = parent_file_path(&path);
        let max_bytes = self.max_list_json_bytes.load(Ordering::Relaxed);
        let (page, truncated) = fit_file_list_entries(&path, &parent, offset, total, page, max_bytes);
        let data = json!({
            "path": path,
            "parent": parent,
            "roots": filesystem_roots(),
            "entries": page,
            "offset": offset,
            "total": total,
            "truncated": truncated,
        });
        let list_err = if truncated {
            Some("directory listing truncated")
        } else {
            None
        };
        self.respond(request, Some(data), list_err);
    }

    pub fn roots(&self, request: &FileRequest) {
        self.respond(
            request,
            Some(json!({
                "home": user_home_directory(),
                "roots": filesystem_roots(),
                "separator": path_separator(),
            })),
            None,
        );
    }

    pub fn stat(&self, request: &FileRequest) {
        let path = match normalize_file_path(&request.path) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
        };
        let name = Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.clone());
        let entry = FileEntry {
            hidden: name.starts_with('.'),
            name,
            path,
            size: meta.len() as i64,
            mode: format_file_mode(&meta),
            modified_at: format_mod_time(&meta),
            directory: meta.is_dir(),
            symlink: meta.file_type().is_symlink(),
            protected: false,
        };
        self.respond(request, serde_json::to_value(entry).ok(), None);
    }

    pub fn read(&self, request: &FileRequest) {
        let path = match normalize_file_path(&request.path) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(err) => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
        };
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(err) => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
        };
        if meta.is_dir() {
            self.respond(request, None, Some("path is a directory"));
            return;
        }
        let offset = file_request_offset(request);
        let mut max_bytes = request.max_bytes;
        if max_bytes <= 0 {
            max_bytes = 64 << 10;
        }
        if max_bytes > 256 << 10 {
            max_bytes = 256 << 10;
        }
        if let Err(err) = file.seek(SeekFrom::Start(offset as u64)) {
            self.respond(request, None, Some(&err.to_string()));
            return;
        }
        let mut buf = vec![0u8; max_bytes as usize];
        let n = match read_full_or_eof(&mut file, &mut buf) {
            Ok(n) => n,
            Err(err) => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
        };
        buf.truncate(n);
        let size = meta.len() as i64;
        let encoding = request.encoding.trim().to_ascii_lowercase();
        let (final_encoding, content) = if encoding == "base64" || !is_mostly_text(&buf) {
            ("base64", base64_encode(&buf))
        } else {
            ("utf-8", String::from_utf8_lossy(&buf).into_owned())
        };
        self.respond(
            request,
            Some(json!({
                "path": path,
                "offset": offset,
                "bytes": buf.len(),
                "size": size,
                "next": offset + buf.len() as i64,
                "eof": offset + buf.len() as i64 >= size,
                "encoding": final_encoding,
                "content": content,
            })),
            None,
        );
    }

    pub fn write(&self, request: &FileRequest, cancel: &CancelToken) {
        let path = match normalize_file_path(&request.path) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        let content = if request.encoding.trim().eq_ignore_ascii_case("base64") {
            match base64_decode(&request.content) {
                Ok(b) => b,
                Err(err) => {
                    self.respond(request, None, Some(&err));
                    return;
                }
            }
        } else {
            request.content.as_bytes().to_vec()
        };
        if content.len() > 256 << 10 {
            self.respond(request, None, Some("file is too large for a single write"));
            return;
        }
        if cancel.is_cancelled() {
            self.respond(request, None, Some("context canceled"));
            return;
        }
        let dir = Path::new(&path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Err(err) = fs::create_dir_all(dir) {
            self.respond(request, None, Some(&err.to_string()));
            return;
        }
        if !request.overwrite && fs::symlink_metadata(&path).is_ok() {
            self.respond(request, None, Some("file already exists"));
            return;
        }
        let (mut tmp, tmp_path) = match create_temp_file_in(dir, ".lite-write-", false) {
            Ok(pair) => pair,
            Err(err) => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
        };
        if let Err(err) = tmp.write_all(&content) {
            drop(tmp);
            let _ = fs::remove_file(&tmp_path);
            self.respond(request, None, Some(&err.to_string()));
            return;
        }
        drop(tmp);
        if let Err(err) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            self.respond(request, None, Some(&err.to_string()));
            return;
        }
        self.respond(
            request,
            Some(json!({ "path": path, "bytes": content.len() })),
            None,
        );
    }

    pub fn mkdir(&self, request: &FileRequest) {
        let res = normalize_file_path(&request.path).and_then(|path| {
            if request.recursive {
                fs::create_dir_all(&path).map_err(|e| e.to_string())
            } else {
                fs::create_dir(&path).map_err(|e| e.to_string())
            }
        });
        self.respond(request, None, res.err().as_deref());
    }

    pub fn create(&self, request: &FileRequest) {
        let res = normalize_file_path(&request.path).and_then(|path| {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o644);
            }
            opts.open(&path).map(|_| ()).map_err(|e| e.to_string())
        });
        self.respond(request, None, res.err().as_deref());
    }

    pub fn rename(&self, request: &FileRequest) {
        let source = match normalize_file_path(&request.path) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        if is_filesystem_root(&source) {
            self.respond(request, None, Some("filesystem roots cannot be renamed"));
            return;
        }
        let destination = match normalize_file_path(&request.destination) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        match fs::symlink_metadata(&destination) {
            Ok(_) => {
                self.respond(request, None, Some("destination already exists"));
                return;
            }
            Err(err) if err.kind() != io::ErrorKind::NotFound => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
            Err(_) => {}
        }
        let res = fs::rename(&source, &destination).map_err(|e| e.to_string());
        self.respond(request, None, res.err().as_deref());
    }

    pub fn copy(&self, request: &FileRequest, cancel: &CancelToken) {
        let source = match normalize_file_path(&request.path) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        let destination = match normalize_file_path(&request.destination) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        let res = copy_path_ctx(cancel, &source, &destination);
        self.respond(request, None, res.err().as_deref());
    }

    pub fn remove(&self, request: &FileRequest, cancel: &CancelToken) {
        let path = match normalize_file_path(&request.path) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        if is_filesystem_root(&path) {
            self.respond(request, None, Some("filesystem roots cannot be deleted"));
            return;
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.is_dir() && !request.recursive {
                    self.respond(
                        request,
                        None,
                        Some("directory deletion requires recursive confirmation"),
                    );
                    return;
                }
            }
            Err(err) => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
        }
        if cancel.is_cancelled() {
            self.respond(request, None, Some("context canceled"));
            return;
        }
        let res = if request.recursive {
            let p = Path::new(&path);
            if fs::symlink_metadata(p)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
            {
                fs::remove_dir_all(p)
            } else {
                fs::remove_file(p)
            }
        } else {
            fs::remove_file(&path).or_else(|e| {
                if fs::symlink_metadata(&path).map(|m| m.is_dir()).unwrap_or(false) {
                    fs::remove_dir(&path)
                } else {
                    Err(e)
                }
            })
        };
        self.respond(request, None, res.err().map(|e| e.to_string()).as_deref());
    }

    pub fn begin_download_handle(&self, request: &FileRequest) {
        let path = match normalize_file_path(&request.path) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
        };
        if !meta.file_type().is_file() || meta.file_type().is_symlink() {
            self.respond(request, None, Some("only regular files can be downloaded"));
            return;
        }
        let size = meta.len() as i64;
        if size > MAX_FILE_TRANSFER_SIZE {
            self.respond(
                request,
                None,
                Some(&format!(
                    "file exceeds the {} byte transfer limit",
                    MAX_FILE_TRANSFER_SIZE
                )),
            );
            return;
        }
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(err) => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
        };
        let download_id = {
            let trimmed = request.download_id.trim();
            if trimmed.is_empty() {
                new_transfer_id()
            } else {
                trimmed.to_string()
            }
        };
        let reg_err = {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                Some("file manager is closed")
            } else if st.downloads.len() >= MAX_CONCURRENT_DOWNLOADS {
                Some("too many concurrent downloads")
            } else {
                st.downloads.insert(
                    download_id.clone(),
                    Arc::new(Mutex::new(DownloadHandle {
                        file,
                        path: path.clone(),
                        size,
                    })),
                );
                None
            }
        };
        if let Some(err) = reg_err {
            self.respond(request, None, Some(err));
            return;
        }
        self.respond(
            request,
            Some(json!({
                "download_id": download_id,
                "path": path,
                "size": size,
            })),
            None,
        );
    }

    pub fn read_download_handle(&self, request: &FileRequest) {
        let handle = {
            let st = self.state.lock().unwrap();
            st.downloads.get(request.download_id.trim()).cloned()
        };
        let Some(handle) = handle else {
            self.respond(request, None, Some("download session not found"));
            return;
        };
        let offset = file_request_offset(request);
        let mut max_bytes = request.max_bytes;
        if max_bytes <= 0 || max_bytes as usize > MAX_FILE_CHUNK_SIZE {
            max_bytes = MAX_FILE_CHUNK_SIZE as i64;
        }
        let read_res: Result<(Vec<u8>, String, i64), String> = {
            let mut guard = handle.lock().unwrap();
            if let Err(err) = guard.file.seek(SeekFrom::Start(offset as u64)) {
                Err(err.to_string())
            } else {
                let mut buf = vec![0u8; max_bytes as usize];
                match read_full_or_eof(&mut guard.file, &mut buf) {
                    Ok(n) => {
                        buf.truncate(n);
                        Ok((buf, guard.path.clone(), guard.size))
                    }
                    Err(err) => Err(err.to_string()),
                }
            }
        };
        let (buf, path, size) = match read_res {
            Ok(v) => v,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        self.respond(
            request,
            Some(json!({
                "download_id": request.download_id,
                "path": path,
                "offset": offset,
                "bytes": buf.len(),
                "size": size,
                "next": offset + buf.len() as i64,
                "eof": offset + buf.len() as i64 >= size,
                "encoding": "base64",
                "content": base64_encode(&buf),
            })),
            None,
        );
    }

    pub fn close_download_handle(&self, request: &FileRequest) {
        let download_id = request.download_id.trim().to_string();
        let removed = {
            let mut st = self.state.lock().unwrap();
            st.downloads.remove(&download_id)
        };
        if removed.is_none() {
            self.respond(request, None, Some("download session not found"));
            return;
        }
        self.respond(
            request,
            Some(json!({ "download_id": download_id, "closed": true })),
            None,
        );
    }

    fn try_begin_download(&self) -> bool {
        let mut st = self.state.lock().unwrap();
        if st.closed || st.active_downloads >= MAX_CONCURRENT_DOWNLOADS {
            return false;
        }
        st.active_downloads += 1;
        true
    }

    fn end_download(&self) {
        let mut st = self.state.lock().unwrap();
        st.active_downloads = st.active_downloads.saturating_sub(1);
    }

    pub fn start_upload(&self, request: &FileRequest) {
        let target = match normalize_file_path(&request.path) {
            Ok(p) => p,
            Err(err) => {
                self.respond(request, None, Some(&err));
                return;
            }
        };
        if let Err(err) = validate_upload_target(&target, request.overwrite) {
            self.respond(request, None, Some(&err));
            return;
        }
        if request.size < 0 || request.size > MAX_FILE_TRANSFER_SIZE {
            self.respond(
                request,
                None,
                Some(&format!(
                    "file exceeds the {} byte transfer limit",
                    MAX_FILE_TRANSFER_SIZE
                )),
            );
            return;
        }
        let dir = Path::new(&target)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let (temp_file, temp_path) = match create_temp_file_in(dir, ".lite-upload-", true) {
            Ok(pair) => pair,
            Err(err) => {
                self.respond(request, None, Some(&err.to_string()));
                return;
            }
        };
        let upload_id = new_transfer_id();
        let reg_err = {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                Some(("file manager is closed", Some((temp_file, temp_path))))
            } else if st.upload_count >= MAX_CONCURRENT_UPLOADS {
                Some(("too many concurrent uploads", Some((temp_file, temp_path))))
            } else if st.reserved_upload_bytes.saturating_add(request.size) > MAX_FILE_TRANSFER_SIZE {
                Some((
                    "session upload size exceeds the transfer limit",
                    Some((temp_file, temp_path)),
                ))
            } else {
                st.upload_count += 1;
                st.reserved_upload_bytes += request.size;
                st.uploads.insert(
                    upload_id.clone(),
                    Arc::new(Mutex::new(UploadState {
                        file: Some(temp_file),
                        temp_path,
                        target,
                        expected: request.size,
                        received: 0,
                        overwrite: request.overwrite,
                        hasher: Sha256::new(),
                        pending: HashMap::new(),
                    })),
                );
                None
            }
        };
        if let Some((err, temp)) = reg_err {
            if let Some((f, path)) = temp {
                drop(f);
                let _ = fs::remove_file(&path);
            }
            self.respond(request, None, Some(err));
            return;
        }
        self.respond(request, Some(json!({ "upload_id": upload_id })), None);
    }

    pub fn upload_chunk(&self, request: FileRequest) {
        let data = match base64_decode(&request.data) {
            Ok(b) => b,
            Err(_) => {
                self.respond(&request, None, Some("invalid upload chunk"));
                return;
            }
        };
        self.upload_chunk_bytes(request, &data);
    }

    pub fn upload_chunk_bytes(&self, request: FileRequest, data: &[u8]) {
        let upload = {
            let st = self.state.lock().unwrap();
            st.uploads.get(&request.upload_id).cloned()
        };
        let Some(upload) = upload else {
            self.respond(&request, None, Some("upload session not found"));
            return;
        };
        if data.is_empty() {
            self.respond(&request, None, Some("upload chunk is empty"));
            return;
        }
        if data.len() > MAX_FILE_CHUNK_SIZE {
            self.respond(&request, None, Some("upload chunk is too large"));
            return;
        }
        let results = {
            let mut guard = upload.lock().unwrap();
            accept_upload_chunk_locked(&mut guard, request, data)
        };
        for result in results {
            if let Some(err) = result.err {
                self.respond(&result.request, None, Some(&err));
            } else {
                self.respond(
                    &result.request,
                    Some(json!({ "received": result.received })),
                    None,
                );
            }
        }
    }

    fn forget_upload(&self, upload_id: &str) -> Option<Arc<Mutex<UploadState>>> {
        let mut st = self.state.lock().unwrap();
        let upload = st.uploads.remove(upload_id)?;
        let expected = upload.lock().unwrap().expected;
        st.upload_count = st.upload_count.saturating_sub(1);
        st.reserved_upload_bytes = (st.reserved_upload_bytes - expected).max(0);
        Some(upload)
    }

    pub fn finish_upload(&self, request: &FileRequest) {
        let Some(upload) = self.forget_upload(&request.upload_id) else {
            self.respond(request, None, Some("upload session not found"));
            return;
        };
        let outcome: Result<(String, i64), String> = {
            let mut u = upload.lock().unwrap();
            if u.received != u.expected {
                u.file.take();
                let _ = fs::remove_file(&u.temp_path);
                Err("uploaded size does not match declared size".to_string())
            } else {
                let actual_hash = hex_lower(&u.hasher.clone().finalize());
                if !request.sha256.is_empty() && !request.sha256.eq_ignore_ascii_case(&actual_hash)
                {
                    u.file.take();
                    let _ = fs::remove_file(&u.temp_path);
                    Err("uploaded file checksum mismatch".to_string())
                } else {
                    let sync_res = u
                        .file
                        .as_ref()
                        .map(|f| f.sync_all().map_err(|e| e.to_string()))
                        .unwrap_or(Ok(()));
                    // Close handle before renaming (essential on Windows).
                    u.file.take();
                    match sync_res
                        .and_then(|()| validate_upload_target(&u.target, u.overwrite))
                        .and_then(|()| {
                            replace_uploaded_file(&u.temp_path, Path::new(&u.target), u.overwrite)
                        }) {
                        Ok(()) => Ok((actual_hash, u.received)),
                        Err(err) => {
                            let _ = fs::remove_file(&u.temp_path);
                            Err(err)
                        }
                    }
                }
            }
        };
        match outcome {
            Ok((actual_hash, received)) => self.respond(
                request,
                Some(json!({ "sha256": actual_hash, "size": received })),
                None,
            ),
            Err(err) => self.respond(request, None, Some(&err)),
        }
    }

    pub fn cancel_upload(&self, request: &FileRequest) {
        let Some(upload) = self.forget_upload(&request.upload_id) else {
            self.respond(request, None, Some("upload session not found"));
            return;
        };
        let mut u = upload.lock().unwrap();
        u.file.take();
        let _ = fs::remove_file(&u.temp_path);
        drop(u);
        self.respond(request, None, None);
    }

    pub fn download(&self, request: &FileRequest) {
        let path = match normalize_file_path(&request.path) {
            Ok(p) => p,
            Err(err) => {
                let _ = self.writer.write_json(json!({
                    "type": "file.download.error",
                    "id": request.id,
                    "error": err,
                }));
                return;
            }
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                let _ = self.writer.write_json(json!({
                    "type": "file.download.error",
                    "id": request.id,
                    "error": err.to_string(),
                }));
                return;
            }
        };
        if !meta.file_type().is_file() || meta.file_type().is_symlink() {
            let _ = self.writer.write_json(json!({
                "type": "file.download.error",
                "id": request.id,
                "error": "only regular files can be downloaded",
            }));
            return;
        }
        let size = meta.len() as i64;
        if size > MAX_FILE_TRANSFER_SIZE {
            let _ = self.writer.write_json(json!({
                "type": "file.download.error",
                "id": request.id,
                "error": format!("file exceeds the {} byte transfer limit", MAX_FILE_TRANSFER_SIZE),
            }));
            return;
        }
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(err) => {
                let _ = self.writer.write_json(json!({
                    "type": "file.download.error",
                    "id": request.id,
                    "error": err.to_string(),
                }));
                return;
            }
        };
        let name = Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.clone());
        let _ = self.writer.write_json(json!({
            "type": "file.download.begin",
            "id": request.id,
            "name": name,
            "size": size,
        }));
        let mut hasher = Sha256::new();
        let use_binary = request.binary && self.writer.supports_binary();
        let chunk_size = if use_binary {
            BINARY_DOWNLOAD_CHUNK_SIZE
        } else {
            DOWNLOAD_CHUNK_SIZE
        };
        let mut buffer = vec![0u8; chunk_size];
        let mut sequence: u64 = 0;
        loop {
            if self.cancel.is_cancelled() {
                return;
            }
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    hasher.update(&buffer[..count]);
                    let send_res = if use_binary {
                        encode_download_frame(&request.id, sequence, &buffer[..count])
                            .and_then(|frame| self.writer.write_binary(frame))
                    } else {
                        self.writer.write_json(json!({
                            "type": "file.download.chunk",
                            "id": request.id,
                            "sequence": sequence,
                            "data": base64_encode(&buffer[..count]),
                        }))
                    };
                    if send_res.is_err() {
                        return;
                    }
                    sequence += 1;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = self.writer.write_json(json!({
                        "type": "file.download.error",
                        "id": request.id,
                        "error": err.to_string(),
                    }));
                    return;
                }
            }
        }
        let _ = self.writer.write_json(json!({
            "type": "file.download.end",
            "id": request.id,
            "sha256": hex_lower(&hasher.finalize()),
        }));
    }
}

impl Drop for FileManager {
    fn drop(&mut self) {
        self.close();
    }
}

fn accept_upload_chunk_locked(
    upload: &mut UploadState,
    request: FileRequest,
    data: &[u8],
) -> Vec<UploadChunkResult> {
    let offset = match request.offset {
        Some(v) if v < 0 => {
            return vec![UploadChunkResult {
                request,
                received: upload.received,
                err: Some("upload chunk offset mismatch".to_string()),
            }];
        }
        Some(v) => v,
        None => upload.received,
    };
    let end = match offset.checked_add(data.len() as i64) {
        Some(e) => e,
        None => {
            return vec![UploadChunkResult {
                request,
                received: upload.received,
                err: Some("upload exceeds declared size".to_string()),
            }];
        }
    };
    if offset < upload.received || end > upload.expected {
        let message = if offset >= upload.received {
            "upload exceeds declared size"
        } else {
            "upload chunk offset mismatch"
        };
        return vec![UploadChunkResult {
            request,
            received: upload.received,
            err: Some(message.to_string()),
        }];
    }
    if offset > upload.received {
        if upload.pending.contains_key(&offset) || upload.pending.len() >= MAX_PENDING_UPLOAD_CHUNKS
        {
            return vec![UploadChunkResult {
                request,
                received: upload.received,
                err: Some("upload chunk offset mismatch".to_string()),
            }];
        }
        upload.pending.insert(
            offset,
            ParkedUploadChunk {
                request,
                data: data.to_vec(),
            },
        );
        return Vec::new();
    }

    let mut results = Vec::with_capacity(1 + upload.pending.len());
    if let Err(err) = write_upload_chunk_locked(upload, data) {
        return vec![UploadChunkResult {
            request,
            received: upload.received,
            err: Some(err.to_string()),
        }];
    }
    results.push(UploadChunkResult {
        request,
        received: upload.received,
        err: None,
    });
    while let Some(parked) = upload.pending.remove(&upload.received) {
        if let Err(err) = write_upload_chunk_locked(upload, &parked.data) {
            results.push(UploadChunkResult {
                request: parked.request,
                received: upload.received,
                err: Some(err.to_string()),
            });
            break;
        }
        results.push(UploadChunkResult {
            request: parked.request,
            received: upload.received,
            err: None,
        });
    }
    results
}

fn write_upload_chunk_locked(upload: &mut UploadState, data: &[u8]) -> io::Result<()> {
    let Some(ref mut file) = upload.file else {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "upload file closed",
        ));
    };
    file.write_all(data)?;
    upload.received += data.len() as i64;
    upload.hasher.update(data);
    Ok(())
}

pub fn is_file_message(message_type: &str) -> bool {
    message_type.starts_with("file.")
}

pub fn normalize_file_path(value: &str) -> Result<String, String> {
    if value.contains('\0') {
        return Err("invalid path".to_string());
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(filesystem_roots()[0].clone());
    }
    let p = Path::new(trimmed);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        PathBuf::from(&filesystem_roots()[0]).join(p)
    };
    Ok(clean_path(&joined).to_string_lossy().into_owned())
}

fn clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => {
                out.push(comp.as_os_str());
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !has_root {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

pub fn parent_file_path(path: &str) -> String {
    let cleaned = clean_path(Path::new(path));
    match cleaned.parent() {
        Some(parent) if !parent.as_os_str().is_empty() && parent != cleaned => {
            parent.to_string_lossy().into_owned()
        }
        _ => String::new(),
    }
}

pub fn is_filesystem_root(path: &str) -> bool {
    let cleaned = clean_path(Path::new(path));
    if cleaned.parent().is_none() || cleaned.parent() == Some(cleaned.as_path()) {
        return true;
    }
    if is_path_root_extra(&cleaned) {
        return true;
    }
    let cleaned_str = cleaned.to_string_lossy();
    for root in filesystem_roots() {
        let root_clean = clean_path(Path::new(&root));
        if cleaned_str.eq_ignore_ascii_case(&root_clean.to_string_lossy()) {
            return true;
        }
    }
    false
}

fn fit_file_list_entries(
    path: &str,
    parent: &str,
    offset: usize,
    total: usize,
    mut entries: Vec<FileEntry>,
    max_bytes: usize,
) -> (Vec<FileEntry>, bool) {
    let mut truncated = false;
    let roots = filesystem_roots();
    loop {
        let payload = json!({
            "path": path,
            "parent": parent,
            "roots": roots,
            "entries": entries,
            "offset": offset,
            "total": total,
            "truncated": truncated,
        });
        let encoded = serde_json::to_vec(&payload).unwrap_or_default();
        if encoded.len() <= max_bytes {
            return (entries, truncated);
        }
        if entries.is_empty() {
            return (entries, true);
        }
        truncated = true;
        let mut next = entries.len() - 1;
        if !encoded.is_empty() {
            let shrunk = entries.len().saturating_mul(max_bytes) / encoded.len();
            if shrunk < next {
                next = shrunk;
            }
        }
        if next >= entries.len() {
            next = entries.len() - 1;
        }
        entries.truncate(next);
    }
}

fn is_mostly_text(buf: &[u8]) -> bool {
    !buf.contains(&0)
}

fn read_full_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn validate_upload_target(target: &str, overwrite: bool) -> Result<(), String> {
    let meta = match fs::symlink_metadata(target) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.to_string()),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("upload target must be a regular file".to_string());
    }
    if !overwrite {
        return Err("destination already exists".to_string());
    }
    Ok(())
}

fn replace_uploaded_file(temp_path: &Path, target: &Path, overwrite: bool) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        let _ = overwrite;
        fs::rename(temp_path, target).map_err(|e| e.to_string())
    }
    #[cfg(windows)]
    {
        if !overwrite {
            return fs::rename(temp_path, target).map_err(|e| e.to_string());
        }
        match fs::symlink_metadata(target) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return fs::rename(temp_path, target).map_err(|e| e.to_string());
            }
            Err(err) => return Err(err.to_string()),
            Ok(_) => {}
        }
        let backup_id = new_transfer_id();
        let backup = target
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!(".lite-backup-{backup_id}"));
        fs::rename(target, &backup).map_err(|e| e.to_string())?;
        if let Err(err) = fs::rename(temp_path, target) {
            let restore = fs::rename(&backup, target);
            return Err(match restore {
                Ok(()) => err.to_string(),
                Err(rerr) => format!("{err}; restore backup failed: {rerr}"),
            });
        }
        let _ = fs::remove_file(&backup);
        Ok(())
    }
}

pub fn copy_path(source: &str, destination: &str) -> Result<(), String> {
    copy_path_ctx(&CancelToken::new(), source, destination)
}

pub fn copy_path_ctx(cancel: &CancelToken, source: &str, destination: &str) -> Result<(), String> {
    if cancel.is_cancelled() {
        return Err("context canceled".to_string());
    }
    if is_filesystem_root(source) || is_filesystem_root(destination) {
        return Err("filesystem roots cannot be copied".to_string());
    }
    let source_meta = fs::symlink_metadata(source).map_err(|e| e.to_string())?;
    if source_meta.file_type().is_symlink() {
        return Err("symbolic links cannot be copied".to_string());
    }
    match fs::symlink_metadata(destination) {
        Ok(_) => return Err("destination already exists".to_string()),
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err.to_string()),
        Err(_) => {}
    }
    if path_has_symlink(Path::new(source)).map_err(|e| e.to_string())? {
        return Err("paths containing symbolic links cannot be copied".to_string());
    }
    if let Some(dest_parent) = Path::new(destination).parent() {
        if !dest_parent.as_os_str().is_empty()
            && path_has_symlink(dest_parent).map_err(|e| e.to_string())?
        {
            return Err("copy destinations cannot use symbolic links".to_string());
        }
    }
    let abs_source = absolute_clean(Path::new(source)).map_err(|e| e.to_string())?;
    let abs_dest = absolute_clean(Path::new(destination)).map_err(|e| e.to_string())?;
    if source_meta.is_dir() {
        if path_contains(&abs_source, &abs_dest) {
            return Err("a directory cannot be copied into itself".to_string());
        }
        validate_copy_directory(Path::new(source))?;
        return copy_directory(cancel, Path::new(source), Path::new(destination));
    }
    if !source_meta.file_type().is_file() {
        return Err("only regular files and directories can be copied".to_string());
    }
    copy_regular_file(
        cancel,
        Path::new(source),
        Path::new(destination),
        &source_meta,
    )
}

fn absolute_clean(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(clean_path(path))
    } else {
        Ok(clean_path(&std::env::current_dir()?.join(path)))
    }
}

fn path_has_symlink(path: &Path) -> io::Result<bool> {
    let mut current = absolute_clean(path)?;
    loop {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => return Ok(true),
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() && parent != current => {
                current = parent.to_path_buf();
            }
            _ => return Ok(false),
        }
    }
}

fn path_contains(parent: &Path, child: &Path) -> bool {
    let p_comps: Vec<String> = parent
        .components()
        .map(|c| {
            let s = c.as_os_str().to_string_lossy();
            if cfg!(windows) {
                s.to_ascii_lowercase()
            } else {
                s.into_owned()
            }
        })
        .collect();
    let c_comps: Vec<String> = child
        .components()
        .map(|c| {
            let s = c.as_os_str().to_string_lossy();
            if cfg!(windows) {
                s.to_ascii_lowercase()
            } else {
                s.into_owned()
            }
        })
        .collect();
    if c_comps.len() < p_comps.len() {
        return false;
    }
    c_comps[..p_comps.len()] == p_comps[..]
}

fn validate_copy_directory(source: &Path) -> Result<(), String> {
    let entries = fs::read_dir(source).map_err(|e| e.to_string())?;
    for item in entries {
        let entry = item.map_err(|e| e.to_string())?;
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_symlink() {
            return Err("directories containing symbolic links cannot be copied".to_string());
        }
        if ft.is_dir() {
            validate_copy_directory(&entry.path())?;
        } else if !ft.is_file() {
            return Err("directories containing special files cannot be copied".to_string());
        }
    }
    Ok(())
}

fn copy_directory(cancel: &CancelToken, source: &Path, destination: &Path) -> Result<(), String> {
    let source_meta = fs::metadata(source).map_err(|e| e.to_string())?;
    create_dir_with_mode(destination, &source_meta).map_err(|e| e.to_string())?;
    let res = copy_directory_contents(cancel, source, destination);
    if res.is_err() {
        let _ = fs::remove_dir_all(destination);
    }
    res
}

fn copy_directory_contents(
    cancel: &CancelToken,
    source: &Path,
    destination: &Path,
) -> Result<(), String> {
    let entries = fs::read_dir(source).map_err(|e| e.to_string())?;
    for item in entries {
        if cancel.is_cancelled() {
            return Err("context canceled".to_string());
        }
        let entry = item.map_err(|e| e.to_string())?;
        let src_path = entry.path();
        let dst_path = destination.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            create_dir_with_mode(&dst_path, &meta).map_err(|e| e.to_string())?;
            copy_directory_contents(cancel, &src_path, &dst_path)?;
        } else {
            copy_regular_file(cancel, &src_path, &dst_path, &meta)?;
        }
    }
    Ok(())
}

fn create_dir_with_mode(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
    fs::create_dir(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(meta.permissions().mode() & 0o777));
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
    }
    Ok(())
}

fn copy_regular_file(
    cancel: &CancelToken,
    source: &Path,
    destination: &Path,
    source_meta: &fs::Metadata,
) -> Result<(), String> {
    let mut input = File::open(source).map_err(|e| e.to_string())?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(source_meta.permissions().mode() & 0o777);
    }
    #[cfg(not(unix))]
    {
        let _ = source_meta;
    }
    let mut output = opts.open(destination).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 32 * 1024];
    let copy_res: Result<(), String> = (|| {
        loop {
            if cancel.is_cancelled() {
                return Err("context canceled".to_string());
            }
            let n = match input.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.to_string()),
            };
            output.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
        output.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    })();
    drop(output);
    if copy_res.is_err() {
        let _ = fs::remove_file(destination);
    }
    copy_res
}

fn create_temp_file_in(dir: &Path, prefix: &str, mode_0600: bool) -> io::Result<(File, PathBuf)> {
    for _ in 0..32 {
        let suffix = new_transfer_id();
        let path = dir.join(format!("{prefix}{suffix}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if mode_0600 { 0o600 } else { 0o644 });
        }
        #[cfg(not(unix))]
        {
            let _ = mode_0600;
        }
        match opts.open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create unique temp file",
    ))
}

fn new_transfer_id() -> String {
    let bytes: [u8; 16] = rand::random();
    hex_lower(&bytes)
}

fn format_mod_time(meta: &fs::Metadata) -> String {
    let ts = meta.modified().unwrap_or(UNIX_EPOCH);
    let dt: DateTime<Utc> = DateTime::<Utc>::from(ts);
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn format_file_mode(meta: &fs::Metadata) -> String {
    let ft = meta.file_type();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let mut s = String::with_capacity(10);
        if ft.is_dir() {
            s.push('d');
        } else if ft.is_symlink() {
            s.push('L');
        } else if ft.is_fifo() {
            s.push('p');
        } else if ft.is_socket() {
            s.push('S');
        } else if ft.is_char_device() {
            s.push_str("Dc");
        } else if ft.is_block_device() {
            s.push('D');
        } else {
            s.push('-');
        }
        let m = meta.permissions().mode();
        const CHARS: [char; 9] = ['r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'];
        for (i, ch) in CHARS.iter().enumerate() {
            if (m & (1 << (8 - i))) != 0 {
                s.push(*ch);
            } else {
                s.push('-');
            }
        }
        s
    }
    #[cfg(not(unix))]
    {
        let mut s = String::with_capacity(10);
        if ft.is_dir() {
            s.push('d');
            if meta.permissions().readonly() {
                s.push_str("r-xr-xr-x");
            } else {
                s.push_str("rwxrwxrwx");
            }
        } else if ft.is_symlink() {
            s.push_str("Lrwxrwxrwx");
        } else {
            s.push('-');
            if meta.permissions().readonly() {
                s.push_str("r--r--r--");
            } else {
                s.push_str("rw-rw-rw-");
            }
        }
        s
    }
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut filtered = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b == b'\r' || b == b'\n' {
            continue;
        }
        filtered.push(b);
    }
    if filtered.is_empty() {
        return Ok(Vec::new());
    }
    if filtered.len() % 4 != 0 {
        return Err("illegal base64 data".to_string());
    }
    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    let total_groups = filtered.len() / 4;
    for (idx, group) in filtered.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_groups;
        let a = b64_val(group[0]).ok_or_else(|| "illegal base64 data".to_string())?;
        let b = b64_val(group[1]).ok_or_else(|| "illegal base64 data".to_string())?;
        match (group[2], group[3]) {
            (b'=', b'=') if is_last => {
                out.push((a << 2) | (b >> 4));
            }
            (c_byte, b'=') if is_last => {
                let c = b64_val(c_byte).ok_or_else(|| "illegal base64 data".to_string())?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (c_byte, d_byte) => {
                let c = b64_val(c_byte).ok_or_else(|| "illegal base64 data".to_string())?;
                let d = b64_val(d_byte).ok_or_else(|| "illegal base64 data".to_string())?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Incremental FIPS 180-4 SHA-256 implementation (zero external dependencies).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    pub fn new() -> Self {
        Self {
            state: Self::H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().unwrap();
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}
