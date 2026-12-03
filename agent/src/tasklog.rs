use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::remotecontrol::file::write_file_atomic;

pub const STATE_STARTED: &str = "started";
pub const STATE_FINISHED: &str = "finished";
pub const STATE_INTERRUPTED: &str = "interrupted";
pub const DEFAULT_FILE_NAME: &str = "lite-agent-task-log.json";
const DEFAULT_RETAIN: Duration = Duration::from_secs(24 * 60 * 60);
const DEFAULT_CAPACITY: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskLogError {
    AlreadyStarted,
    AlreadyFinished,
    Interrupted,
    LogFull,
    Io(String),
}

impl std::fmt::Display for TaskLogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TaskLogError::AlreadyStarted => write!(f, "task already started"),
            TaskLogError::AlreadyFinished => write!(f, "task already finished"),
            TaskLogError::Interrupted => write!(f, "task execution was interrupted"),
            TaskLogError::LogFull => write!(f, "task log is full"),
            TaskLogError::Io(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for TaskLogError {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub task_id: String,
    pub state: String,
    #[serde(with = "rfc3339_utc")]
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "rfc3339_utc_opt")]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub acked: bool,
}

mod rfc3339_utc {
    use chrono::{DateTime, Utc};
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(dt: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&crate::protocol::v2::format_rfc3339_nano(*dt))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<DateTime<Utc>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        DateTime::parse_from_rfc3339(&s)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(serde::de::Error::custom)
    }
}

mod rfc3339_utc_opt {
    use chrono::{DateTime, Utc};
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(dt: &Option<DateTime<Utc>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match dt {
            Some(ts) => serializer.serialize_str(&crate::protocol::v2::format_rfc3339_nano(*ts)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(s) if s.trim().is_empty() || s == "0001-01-01T00:00:00Z" => Ok(None),
            Some(s) => DateTime::parse_from_rfc3339(&s)
                .map(|dt| Some(dt.with_timezone(&Utc)))
                .map_err(serde::de::Error::custom),
        }
    }
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

struct TaskLogInner {
    path: PathBuf,
    retain: Duration,
    capacity: usize,
    entries: HashMap<String, Entry>,
    fail_next_save: Option<String>,
}

#[derive(Clone)]
pub struct TaskLog {
    inner: Arc<Mutex<TaskLogInner>>,
}

impl std::fmt::Debug for TaskLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.lock().unwrap();
        f.debug_struct("TaskLog")
            .field("path", &guard.path)
            .field("entries", &guard.entries.len())
            .finish()
    }
}

pub fn path_for_config(config_file: &str) -> PathBuf {
    let trimmed = config_file.trim();
    if !trimmed.is_empty() {
        let dir = Path::new(trimmed)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        return dir.join(DEFAULT_FILE_NAME);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join(DEFAULT_FILE_NAME);
        }
    }
    PathBuf::from(DEFAULT_FILE_NAME)
}

pub fn open(path: PathBuf) -> Result<TaskLog, String> {
    let mut inner = TaskLogInner {
        path,
        retain: DEFAULT_RETAIN,
        capacity: DEFAULT_CAPACITY,
        entries: HashMap::new(),
        fail_next_save: None,
    };
    inner.load()?;
    let now = Utc::now();
    let mut dirty = inner.prune(now);
    for entry in inner.entries.values_mut() {
        if entry.state == STATE_STARTED {
            entry.state = STATE_INTERRUPTED.to_string();
            entry.summary = truncate_summary("execution status unknown");
            entry.exit_code = -1;
            if entry.finished_at.is_none() {
                entry.finished_at = Some(now);
            }
            dirty = true;
        }
    }
    if dirty {
        inner.save().map_err(|e| e.to_string())?;
    }
    Ok(TaskLog {
        inner: Arc::new(Mutex::new(inner)),
    })
}

impl TaskLog {
    pub fn begin(&self, task_id: &str) -> Result<Entry, (Option<Entry>, TaskLogError)> {
        let mut inner = self.inner.lock().unwrap();
        inner.prune(Utc::now());
        if let Some(existing) = inner.entries.get(task_id).cloned() {
            let err = match existing.state.as_str() {
                STATE_FINISHED => TaskLogError::AlreadyFinished,
                STATE_INTERRUPTED => TaskLogError::Interrupted,
                _ => TaskLogError::AlreadyStarted,
            };
            return Err((Some(existing), err));
        }
        while inner.entries.len() >= inner.capacity {
            let Some(victim) = oldest_droppable_entry(&inner.entries) else {
                return Err((None, TaskLogError::LogFull));
            };
            inner.entries.remove(&victim);
        }
        let entry = Entry {
            task_id: task_id.to_string(),
            state: STATE_STARTED.to_string(),
            started_at: Utc::now(),
            finished_at: None,
            summary: String::new(),
            exit_code: 0,
            acked: false,
        };
        inner.entries.insert(task_id.to_string(), entry.clone());
        if let Err(err) = inner.save() {
            inner.entries.remove(task_id);
            return Err((None, err));
        }
        Ok(entry)
    }

    pub fn finish(
        &self,
        task_id: &str,
        summary: &str,
        exit_code: i32,
    ) -> Result<Entry, TaskLogError> {
        let mut inner = self.inner.lock().unwrap();
        let previous = inner.entries.get(task_id).cloned();
        let mut entry = previous.clone().unwrap_or_else(|| Entry {
            task_id: task_id.to_string(),
            state: STATE_STARTED.to_string(),
            started_at: Utc::now(),
            finished_at: None,
            summary: String::new(),
            exit_code: 0,
            acked: false,
        });
        entry.state = STATE_FINISHED.to_string();
        entry.finished_at = Some(Utc::now());
        entry.summary = truncate_summary(summary);
        entry.exit_code = exit_code;
        inner.entries.insert(task_id.to_string(), entry.clone());
        if let Err(err) = inner.save() {
            match previous {
                Some(prev) => {
                    inner.entries.insert(task_id.to_string(), prev);
                }
                None => {
                    inner.entries.remove(task_id);
                }
            }
            return Err(err);
        }
        Ok(entry)
    }

    pub fn ack(&self, task_id: &str) -> Result<(), TaskLogError> {
        let mut inner = self.inner.lock().unwrap();
        let Some(mut entry) = inner.entries.get(task_id).cloned() else {
            return Ok(());
        };
        let was_acked = entry.acked;
        entry.acked = true;
        inner.entries.insert(task_id.to_string(), entry.clone());
        if let Err(err) = inner.save() {
            entry.acked = was_acked;
            inner.entries.insert(task_id.to_string(), entry);
            return Err(err);
        }
        Ok(())
    }

    pub fn interrupted(&self) -> Vec<Entry> {
        let inner = self.inner.lock().unwrap();
        inner
            .entries
            .values()
            .filter(|e| e.state == STATE_INTERRUPTED && !e.acked)
            .cloned()
            .collect()
    }

    pub fn pending_reports(&self) -> Vec<Entry> {
        let inner = self.inner.lock().unwrap();
        inner
            .entries
            .values()
            .filter(|e| {
                !e.acked && (e.state == STATE_INTERRUPTED || e.state == STATE_FINISHED)
            })
            .cloned()
            .collect()
    }

    pub fn lookup(&self, task_id: &str) -> Option<Entry> {
        self.inner.lock().unwrap().entries.get(task_id).cloned()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn fail_next_save(&self, err: impl Into<String>) {
        self.inner.lock().unwrap().fail_next_save = Some(err.into());
    }

    pub fn set_limits_for_test(&self, retain: Duration, capacity: usize) {
        let mut inner = self.inner.lock().unwrap();
        if !retain.is_zero() {
            inner.retain = retain;
        }
        if capacity > 0 {
            inner.capacity = capacity;
        }
    }
}

impl TaskLogInner {
    fn load(&mut self) -> Result<(), String> {
        let data = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        let stored: Vec<Entry> = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
        for entry in stored {
            if entry.task_id.is_empty() {
                continue;
            }
            self.entries.insert(entry.task_id.clone(), entry);
        }
        Ok(())
    }

    fn save(&mut self) -> Result<(), TaskLogError> {
        if let Some(msg) = self.fail_next_save.take() {
            return Err(TaskLogError::Io(msg));
        }
        self.prune(Utc::now());
        let mut stored: Vec<Entry> = self.entries.values().cloned().collect();
        stored.sort_by(|a, b| a.task_id.cmp(&b.task_id));
        let data = serde_json::to_vec(&stored).map_err(|e| TaskLogError::Io(e.to_string()))?;
        write_file_atomic(&self.path, &data, 0o600).map_err(|e| TaskLogError::Io(e.to_string()))
    }

    fn prune(&mut self, now: DateTime<Utc>) -> bool {
        let mut dirty = false;
        let retain = chrono::Duration::from_std(self.retain)
            .unwrap_or_else(|_| chrono::Duration::hours(24));
        let expired_ids: Vec<String> = self
            .entries
            .iter()
            .filter_map(|(id, entry)| {
                if is_protected_entry(entry) {
                    return None;
                }
                let stamp = entry.finished_at.unwrap_or(entry.started_at);
                if now.signed_duration_since(stamp) > retain {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        for id in expired_ids {
            self.entries.remove(&id);
            dirty = true;
        }
        while self.entries.len() > self.capacity {
            let Some(victim) = oldest_droppable_entry(&self.entries) else {
                break;
            };
            self.entries.remove(&victim);
            dirty = true;
        }
        dirty
    }
}

fn is_protected_entry(entry: &Entry) -> bool {
    if entry.state == STATE_STARTED {
        return true;
    }
    if (entry.state == STATE_FINISHED || entry.state == STATE_INTERRUPTED) && !entry.acked {
        return true;
    }
    false
}

fn oldest_droppable_entry(entries: &HashMap<String, Entry>) -> Option<String> {
    let mut oldest: Option<(&String, DateTime<Utc>)> = None;
    for (id, entry) in entries {
        if is_protected_entry(entry) {
            continue;
        }
        match oldest {
            None => oldest = Some((id, entry.started_at)),
            Some((_, prev_ts)) if entry.started_at < prev_ts => oldest = Some((id, entry.started_at)),
            _ => {}
        }
    }
    oldest.map(|(id, _)| id.clone())
}

pub fn truncate_summary(summary: &str) -> String {
    const MAX: usize = 64 << 10;
    if summary.len() <= MAX {
        return summary.to_string();
    }
    let mut cut = MAX;
    while cut > 0 && !summary.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}\n[truncated]", &summary[..cut])
}
