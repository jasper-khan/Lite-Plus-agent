use std::collections::HashSet;
use std::path::Path;

use super::keep::keep_port;

pub const PLUS_SSH_DROPIN: &str = "99-lite-plus-port.conf";

#[derive(Debug, Clone)]
pub struct SshFileSnap {
    pub path: String,
    pub data: Vec<u8>,
    pub existed: bool,
}

pub fn parse_ssh_config_ports(text: &str) -> Vec<String> {
    let mut ports = Vec::new();
    let mut in_match = false;
    for raw in text.lines() {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(i) = line.find('#') {
            line = line[..i].trim();
            if line.is_empty() {
                continue;
            }
        }
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else {
            continue;
        };
        let key = first.to_ascii_lowercase();
        if key == "match" {
            in_match = true;
            continue;
        }
        if in_match || key != "port" {
            continue;
        }
        if let Some(val) = fields.next() {
            let port = keep_port(val);
            if !port.is_empty() {
                ports.push(port);
            }
        }
    }
    ports
}

pub fn parse_ssh_config_includes(text: &str, dir: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for raw in text.lines() {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(i) = line.find('#') {
            line = line[..i].trim();
        }
        let mut fields = line.split_whitespace();
        let (Some(key), Some(pattern)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !key.eq_ignore_ascii_case("include") {
            continue;
        }
        let resolved = if ssh_include_abs(pattern) {
            pattern.to_string()
        } else {
            let joined = Path::new(dir).join(pattern);
            joined.to_string_lossy().replace('\\', "/")
        };
        paths.push(resolved);
    }
    paths
}

fn ssh_include_abs(pattern: &str) -> bool {
    let norm = pattern.replace('\\', "/");
    norm.starts_with('/') || Path::new(pattern).is_absolute()
}

pub fn ssh_config_includes_dropins(text: &str) -> bool {
    parse_ssh_config_includes(text, "/etc/ssh")
        .iter()
        .any(|p| p.to_ascii_lowercase().contains("sshd_config.d"))
}

pub fn parse_ssh_listen_ports(text: &str) -> Vec<String> {
    let mut ports = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || !ssh_listen_line(line) {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let addr = fields[3];
        if addr.contains("Local") {
            continue;
        }
        let port = listen_addr_port(addr);
        if !port.is_empty() {
            ports.push(port);
        }
    }
    unique_ssh_ports(&ports)
}

fn ssh_listen_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("sshd") {
        return false;
    }
    if lower.contains("ssh-agent") || lower.contains("sshd-session") {
        return false;
    }
    lower.contains("listen") || lower.starts_with("tcp")
}

fn listen_addr_port(addr: &str) -> String {
    let addr = addr.trim().trim_matches(|c| c == '[' || c == ']');
    if let Some(i) = addr.rfind(':') {
        if i + 1 < addr.len() {
            return keep_port(&addr[i + 1..]);
        }
    }
    String::new()
}

pub fn unique_ssh_ports(input: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(input.len());
    for raw in input {
        let port = keep_port(raw);
        if port.is_empty() || !seen.insert(port.clone()) {
            continue;
        }
        out.push(port);
    }
    out
}

pub fn prefer_ssh_port(ports: &[String]) -> String {
    let uniq = unique_ssh_ports(ports);
    if uniq.is_empty() {
        return String::new();
    }
    for port in &uniq {
        if port != "22" {
            return port.clone();
        }
    }
    uniq[0].clone()
}

pub fn pick_detected_ssh_port(
    listening: &[String],
    configured: &[String],
    sshd_present: bool,
) -> String {
    let port = prefer_ssh_port(listening);
    if !port.is_empty() {
        return port;
    }
    let port = prefer_ssh_port(configured);
    if !port.is_empty() {
        return port;
    }
    if sshd_present {
        "22".to_string()
    } else {
        String::new()
    }
}

pub fn comment_ssh_port_lines(text: &str) -> String {
    let mut lines: Vec<String> = text.split('\n').map(String::from).collect();
    let mut in_match = false;
    for line in &mut lines {
        let trim = line.trim();
        if trim.is_empty() || trim.starts_with('#') {
            continue;
        }
        let Some(first) = trim.split_whitespace().next() else {
            continue;
        };
        let key = first.to_ascii_lowercase();
        if key == "match" {
            in_match = true;
            continue;
        }
        if in_match || key != "port" {
            continue;
        }
        let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
        let indent = &line[..indent_len];
        *line = format!("{indent}# {trim}");
    }
    lines.join("\n")
}

pub fn rewrite_ssh_config_port(text: &str, port: &str) -> String {
    let port = keep_port(port);
    if port.is_empty() {
        return text.to_string();
    }
    let commented = comment_ssh_port_lines(text);
    let mut out = commented.trim_end_matches(['\r', '\n']).to_string();
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!("Port {port}\n"));
    out
}

pub fn plus_ssh_dropin_body(port: &str) -> String {
    format!("# Managed by Lite Plus.\nPort {port}\n")
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use crate::firewall::exec::{look_path, run_cmd, CMD_TIMEOUT};
    use std::fs;
    use std::path::PathBuf;
    use std::time::Duration;

    const LINUX_SSH_CONFIG: &str = "/etc/ssh/sshd_config";
    const LINUX_SSH_DROPIN_DIR: &str = "/etc/ssh/sshd_config.d";

    pub fn detected_ssh_port() -> String {
        pick_detected_ssh_port(
            &linux_ssh_listen_ports(),
            &linux_ssh_config_ports(),
            linux_sshd_present(),
        )
    }

    fn linux_sshd_present() -> bool {
        look_path("sshd") || Path::new("/usr/sbin/sshd").exists()
    }

    fn linux_ssh_listen_ports() -> Vec<String> {
        if look_path("ss") {
            if let Ok(out) = run_cmd(CMD_TIMEOUT, "ss", &["-ltnp"]) {
                let ports = parse_ssh_listen_ports(&out);
                if !ports.is_empty() {
                    return ports;
                }
            }
        }
        if look_path("netstat") {
            if let Ok(out) = run_cmd(CMD_TIMEOUT, "netstat", &["-ltnp"]) {
                return parse_ssh_listen_ports(&out);
            }
        }
        Vec::new()
    }

    fn linux_ssh_config_ports() -> Vec<String> {
        let mut ports = Vec::new();
        for path in linux_ssh_config_files() {
            if let Ok(raw) = fs::read_to_string(&path) {
                ports.extend(parse_ssh_config_ports(&raw));
            }
        }
        ports
    }

    fn expand_simple_glob(pattern: &str) -> Vec<String> {
        let p = Path::new(pattern);
        if !pattern.contains('*') {
            return if p.exists() {
                vec![pattern.to_string()]
            } else {
                Vec::new()
            };
        }
        let Some(dir) = p.parent() else {
            return Vec::new();
        };
        let Some(file_pat) = p.file_name().and_then(|s| s.to_str()) else {
            return Vec::new();
        };
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_s) = name.to_str() else {
                continue;
            };
            if glob_match(file_pat, name_s) {
                out.push(entry.path().to_string_lossy().into_owned());
            }
        }
        out.sort();
        out
    }

    fn glob_match(pat: &str, text: &str) -> bool {
        let (pb, tb) = (pat.as_bytes(), text.as_bytes());
        let (mut pi, mut ti) = (0, 0);
        let (mut star, mut match_i) = (None, 0);
        while ti < tb.len() {
            if pi < pb.len() && (pb[pi] == b'?' || pb[pi] == tb[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < pb.len() && pb[pi] == b'*' {
                star = Some(pi);
                match_i = ti;
                pi += 1;
            } else if let Some(s) = star {
                pi = s + 1;
                match_i += 1;
                ti = match_i;
            } else {
                return false;
            }
        }
        while pi < pb.len() && pb[pi] == b'*' {
            pi += 1;
        }
        pi == pb.len()
    }

    fn linux_ssh_config_files() -> Vec<String> {
        let mut seen = HashSet::new();
        let mut files = Vec::new();
        let mut add = |path: String| {
            if seen.insert(path.clone()) {
                files.push(path);
            }
        };
        add(LINUX_SSH_CONFIG.to_string());
        if let Ok(raw) = fs::read_to_string(LINUX_SSH_CONFIG) {
            for pat in parse_ssh_config_includes(&raw, "/etc/ssh") {
                for m in expand_simple_glob(&pat) {
                    add(m);
                }
            }
        }
        for m in expand_simple_glob(&format!("{LINUX_SSH_DROPIN_DIR}/*.conf")) {
            add(m);
        }
        files
    }

    pub fn snapshot_ssh_configs() -> Vec<SshFileSnap> {
        let paths = linux_ssh_config_files();
        let plus = PathBuf::from(LINUX_SSH_DROPIN_DIR)
            .join(PLUS_SSH_DROPIN)
            .to_string_lossy()
            .into_owned();
        let mut found_plus = false;
        let mut out = Vec::with_capacity(paths.len() + 1);
        for path in paths {
            if path == plus {
                found_plus = true;
            }
            let (existed, data) = match fs::read(&path) {
                Ok(d) => (true, d),
                Err(_) => (false, Vec::new()),
            };
            out.push(SshFileSnap { path, data, existed });
        }
        if !found_plus {
            let (existed, data) = match fs::read(&plus) {
                Ok(d) => (true, d),
                Err(_) => (false, Vec::new()),
            };
            out.push(SshFileSnap {
                path: plus,
                data,
                existed,
            });
        }
        out
    }

    pub fn restore_ssh_configs(snaps: &[SshFileSnap]) {
        if snaps.is_empty() {
            return;
        }
        for snap in snaps {
            if !snap.existed {
                let _ = fs::remove_file(&snap.path);
                continue;
            }
            let _ = fs::write(&snap.path, &snap.data);
        }
        let _ = reload_ssh();
    }

    pub fn sync_ssh_listen_port(raw: &str) -> Result<(), String> {
        let port = keep_port(raw);
        if port.is_empty() {
            return Ok(());
        }
        if prefer_ssh_port(&linux_ssh_listen_ports()) == port {
            return Ok(());
        }
        if detected_ssh_port() == port && prefer_ssh_port(&linux_ssh_config_ports()) == port {
            return Ok(());
        }
        if !linux_sshd_present() {
            return Err("本机没有 sshd，无法改 SSH 监听端口".to_string());
        }
        write_linux_ssh_port(&port)?;
        test_ssh_config().map_err(|e| format!("sshd 配置检查失败: {e}"))?;
        reload_ssh()
    }

    fn write_linux_ssh_port(port: &str) -> Result<(), String> {
        let files = linux_ssh_config_files();
        let main_raw = fs::read_to_string(LINUX_SSH_CONFIG)
            .map_err(|e| format!("读取 sshd_config: {e}"))?;
        let use_dropin = ssh_config_includes_dropins(&main_raw)
            && fs::metadata(LINUX_SSH_DROPIN_DIR)
                .map(|m| m.is_dir())
                .unwrap_or(false);
        for path in files {
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let next = comment_ssh_port_lines(&raw);
            if next != raw {
                fs::write(&path, next).map_err(|e| e.to_string())?;
            }
        }
        if use_dropin {
            fs::create_dir_all(LINUX_SSH_DROPIN_DIR).map_err(|e| e.to_string())?;
            let dropin_path = Path::new(LINUX_SSH_DROPIN_DIR).join(PLUS_SSH_DROPIN);
            return fs::write(dropin_path, plus_ssh_dropin_body(port)).map_err(|e| e.to_string());
        }
        fs::write(LINUX_SSH_CONFIG, rewrite_ssh_config_port(&main_raw, port))
            .map_err(|e| e.to_string())
    }

    fn test_ssh_config() -> Result<(), String> {
        if look_path("sshd") {
            run_cmd(CMD_TIMEOUT, "sshd", &["-t"]).map(|_| ())
        } else {
            run_cmd(CMD_TIMEOUT, "/usr/sbin/sshd", &["-t"]).map(|_| ())
        }
    }

    fn reload_ssh() -> Result<(), String> {
        let t15 = Duration::from_secs(15);
        if look_path("systemctl") {
            if run_cmd(t15, "systemctl", &["reload", "ssh"]).is_ok() {
                return Ok(());
            }
            if run_cmd(t15, "systemctl", &["reload", "sshd"]).is_ok() {
                return Ok(());
            }
        }
        if look_path("pkill") && run_cmd(CMD_TIMEOUT, "pkill", &["-HUP", "-x", "sshd"]).is_ok() {
            return Ok(());
        }
        Err("无法重载 sshd".to_string())
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use crate::firewall::exec::{look_path, run_cmd, CMD_TIMEOUT};
    use std::fs;
    use std::path::PathBuf;
    use std::time::Duration;

    fn windows_ssh_config_path() -> PathBuf {
        let base = std::env::var("ProgramData")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| r"C:\ProgramData".to_string());
        Path::new(&base).join("ssh").join("sshd_config")
    }

    fn windows_sshd_present() -> bool {
        look_path("sshd")
            || windows_ssh_config_path().exists()
            || run_cmd(CMD_TIMEOUT, "sc", &["query", "sshd"]).is_ok()
    }

    fn windows_ssh_config_ports() -> Vec<String> {
        fs::read_to_string(windows_ssh_config_path())
            .map(|raw| parse_ssh_config_ports(&raw))
            .unwrap_or_default()
    }

    pub fn detected_ssh_port() -> String {
        pick_detected_ssh_port(&[], &windows_ssh_config_ports(), windows_sshd_present())
    }

    pub fn snapshot_ssh_configs() -> Vec<SshFileSnap> {
        let path = windows_ssh_config_path();
        let (existed, data) = match fs::read(&path) {
            Ok(d) => (true, d),
            Err(_) => (false, Vec::new()),
        };
        vec![SshFileSnap {
            path: path.to_string_lossy().into_owned(),
            data,
            existed,
        }]
    }

    pub fn restore_ssh_configs(snaps: &[SshFileSnap]) {
        if snaps.is_empty() {
            return;
        }
        for snap in snaps {
            if !snap.existed {
                let _ = fs::remove_file(&snap.path);
                continue;
            }
            let _ = fs::write(&snap.path, &snap.data);
        }
        let _ = reload_ssh();
    }

    pub fn sync_ssh_listen_port(raw: &str) -> Result<(), String> {
        let port = keep_port(raw);
        if port.is_empty() || detected_ssh_port() == port {
            return Ok(());
        }
        if !windows_sshd_present() {
            return Err("本机没有 OpenSSH，无法改 SSH 监听端口".to_string());
        }
        let path = windows_ssh_config_path();
        let current = fs::read_to_string(&path).map_err(|e| format!("读取 sshd_config: {e}"))?;
        fs::write(&path, rewrite_ssh_config_port(&current, &port)).map_err(|e| e.to_string())?;
        reload_ssh()
    }

    fn reload_ssh() -> Result<(), String> {
        let t15 = Duration::from_secs(15);
        if run_cmd(
            t15,
            "powershell",
            &["-NoProfile", "-Command", "Restart-Service -Name sshd -Force"],
        )
        .is_ok()
        {
            return Ok(());
        }
        if run_cmd(t15, "net", &["stop", "sshd"]).is_ok()
            && run_cmd(t15, "net", &["start", "sshd"]).is_ok()
        {
            return Ok(());
        }
        Err("无法重载 OpenSSH".to_string())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod platform {
    use super::*;
    pub fn detected_ssh_port() -> String {
        String::new()
    }
    pub fn snapshot_ssh_configs() -> Vec<SshFileSnap> {
        Vec::new()
    }
    pub fn restore_ssh_configs(_snaps: &[SshFileSnap]) {}
    pub fn sync_ssh_listen_port(_raw: &str) -> Result<(), String> {
        Ok(())
    }
}

pub use platform::{
    detected_ssh_port, restore_ssh_configs, snapshot_ssh_configs, sync_ssh_listen_port,
};
