use std::fs;

use super::layout::{KOMARI_SERVICE_NAME, LITE_SERVICE_NAME, PLUS_SERVICE_NAME};

pub fn official_service_names() -> &'static [&'static str] {
    &[KOMARI_SERVICE_NAME, LITE_SERVICE_NAME, PLUS_SERVICE_NAME]
}

pub fn normalize_exec_path(path: &str) -> String {
    let trimmed = path.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return String::new();
    }
    let cleaned = fs::canonicalize(trimmed)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| trimmed.to_string());
    let cleaned = super::layout::strip_windows_verbatim_prefix(&cleaned);
    if cfg!(windows) {
        super::layout::clean_path_str(&cleaned, "windows").to_ascii_lowercase()
    } else {
        cleaned
    }
}

pub fn paths_refer_to_same_executable(a: &str, b: &str) -> bool {
    let left = normalize_exec_path(a);
    let right = normalize_exec_path(b);
    !left.is_empty() && !right.is_empty() && left == right
}

pub fn first_command_token(command: &str) -> String {
    let command = command.trim();
    if command.is_empty() {
        return String::new();
    }
    if let Some(rest) = command.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    if let Some(i) = command.find([' ', '\t']) {
        return command[..i].trim_matches(|c| c == '"' || c == '\'').to_string();
    }
    command.trim_matches(|c| c == '"' || c == '\'').to_string()
}

pub fn looks_like_nssm(binary_path: &str) -> bool {
    let token = first_command_token(binary_path);
    let base = token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    base == "nssm.exe" || base == "nssm"
}

pub fn binary_path_runs_executable(binary_path: &str, executable: &str) -> bool {
    if looks_like_nssm(binary_path) {
        return false;
    }
    paths_refer_to_same_executable(&first_command_token(binary_path), executable)
}
