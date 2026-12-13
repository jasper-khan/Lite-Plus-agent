use std::fs;

use crate::protocol::v2::PROTECTION_JOURNAL_SSHD;
use crate::relocate::controller::command_exists;

const SSHD_LOG_CANDIDATES: &[&str] = &["/var/log/auth.log", "/var/log/secure"];

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn path_unescape(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("invalid URL escape {:?}", &raw[i..]));
            }
            let (Some(hi), Some(lo)) = (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2])) else {
                let bad = String::from_utf8_lossy(&bytes[i..i + 3]);
                return Err(format!("invalid URL escape {bad:?}"));
            };
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub fn normalize_path(uri: &str) -> Result<String, String> {
    let mut raw = uri.trim();
    if raw.is_empty() {
        return Ok("/".to_string());
    }
    if let Some(i) = raw.find(['?', '#']) {
        raw = &raw[..i];
    }
    let mut unescaped = path_unescape(raw).map_err(|e| format!("path decode: {e}"))?;
    if unescaped.is_empty() {
        return Ok("/".to_string());
    }
    if !unescaped.starts_with('/') {
        unescaped.insert(0, '/');
    }
    Ok(unescaped)
}

pub fn path_matches(path: &str, rules: &[String]) -> bool {
    if path.is_empty() || rules.is_empty() {
        return false;
    }
    for rule in rules {
        let rule = rule.trim();
        if rule.is_empty() {
            continue;
        }
        if rule.ends_with('/') && rule != "/" {
            let trimmed = rule.trim_end_matches('/');
            if path == trimmed || path.starts_with(rule) {
                return true;
            }
            continue;
        }
        if path == rule {
            return true;
        }
    }
    false
}

pub fn detect_sshd_log_path() -> String {
    detect_sshd_log_path_with(
        |p| fs::metadata(p).map(|m| !m.is_dir()).unwrap_or(false),
        command_exists("journalctl"),
    )
}

pub fn detect_sshd_log_path_with<F>(exists: F, journal: bool) -> String
where
    F: Fn(&str) -> bool,
{
    for &path in SSHD_LOG_CANDIDATES {
        if exists(path) {
            return path.to_string();
        }
    }
    if journal {
        return PROTECTION_JOURNAL_SSHD.to_string();
    }
    String::new()
}
