use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::file::write_file_atomic;

pub const STATE_FILE_NAME: &str = "remote-control.state";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub remote_control_enabled: bool,
}

pub fn path_for_executable(executable: &Path) -> Option<PathBuf> {
    if executable.as_os_str().is_empty() {
        return None;
    }
    let dir = executable.parent().unwrap_or_else(|| Path::new(""));
    Some(dir.join(STATE_FILE_NAME))
}

pub fn read(path: &Path) -> Result<Option<bool>, String> {
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
    };
    let raw: Map<String, Value> = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    if !raw.contains_key("remote_control_enabled") {
        return Ok(None);
    }
    let state: State = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    Ok(Some(state.remote_control_enabled))
}

pub fn write_atomic(path: &Path, enabled: bool) -> Result<(), String> {
    let mut payload = serde_json::to_vec(&State {
        remote_control_enabled: enabled,
    })
    .map_err(|e| e.to_string())?;
    payload.push(b'\n');
    write_file_atomic(path, &payload, 0o600).map_err(|e| e.to_string())
}
