use serde::{Deserialize, Serialize};
use std::sync::{OnceLock, RwLock};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub auto_discovery_key: String,
    pub disable_auto_update: bool,
    pub remote_control_enabled: bool,
    pub disable_web_ssh: bool,
    pub memory_mode_available: bool,
    pub token: String,
    pub endpoint: String,
    pub interval: f64,
    pub ignore_unsafe_cert: bool,
    pub max_retries: i32,
    pub reconnect_interval: i32,
    pub info_report_interval: i32,
    pub include_nics: String,
    pub exclude_nics: String,
    pub include_mountpoints: String,
    pub month_rotate: i32,
    pub month_rotate_time: String,
    pub month_rotate_timezone: String,
    pub cf_access_client_id: String,
    pub cf_access_client_secret: String,
    pub memory_include_cache: bool,
    pub memory_report_raw_used: bool,
    pub custom_dns: String,
    pub enable_gpu: bool,
    pub show_warning: bool,
    pub custom_ipv4: String,
    pub custom_ipv6: String,
    pub get_ip_addr_from_nic: bool,
    pub host_proc: String,
    pub config_file: String,
    pub protocol_version: i32,
    pub disable_compression: bool,
    pub prefer_ip_version: String,
    pub nodemgt_udp_probe: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            auto_discovery_key: String::new(),
            disable_auto_update: false,
            remote_control_enabled: false,
            disable_web_ssh: false,
            memory_mode_available: false,
            token: String::new(),
            endpoint: String::new(),
            interval: 3.0,
            ignore_unsafe_cert: false,
            max_retries: 3,
            reconnect_interval: 5,
            info_report_interval: 5,
            include_nics: String::new(),
            exclude_nics: String::new(),
            include_mountpoints: String::new(),
            month_rotate: 0,
            month_rotate_time: String::new(),
            month_rotate_timezone: String::new(),
            cf_access_client_id: String::new(),
            cf_access_client_secret: String::new(),
            memory_include_cache: false,
            memory_report_raw_used: false,
            custom_dns: String::new(),
            enable_gpu: false,
            show_warning: false,
            custom_ipv4: String::new(),
            custom_ipv6: String::new(),
            get_ip_addr_from_nic: false,
            host_proc: String::new(),
            config_file: String::new(),
            protocol_version: 2,
            disable_compression: false,
            prefer_ip_version: String::new(),
            nodemgt_udp_probe: String::new(),
        }
    }
}

static GLOBAL_CONFIG: OnceLock<RwLock<Config>> = OnceLock::new();
static UDP_PROBE_ADDR: OnceLock<RwLock<String>> = OnceLock::new();

fn global_lock() -> &'static RwLock<Config> {
    GLOBAL_CONFIG.get_or_init(|| RwLock::new(Config::default()))
}

fn udp_probe_lock() -> &'static RwLock<String> {
    UDP_PROBE_ADDR.get_or_init(|| RwLock::new(String::new()))
}

pub fn global() -> Config {
    global_lock().read().unwrap().clone()
}

pub fn set_global(cfg: Config) {
    *global_lock().write().unwrap() = cfg;
}

pub fn with_global_mut<R>(f: impl FnOnce(&mut Config) -> R) -> R {
    let mut guard = global_lock().write().unwrap();
    f(&mut guard)
}

/// Reports whether remote terminal, files, exec, and MCP are on.
/// This is the runtime source of truth; do not check `disable_web_ssh` after config load.
pub fn remote_control_enabled() -> bool {
    global_lock().read().unwrap().remote_control_enabled
}

/// Parses `host:port` for `nodemgt_udp_probe`. Empty is valid and means "not configured".
/// Matches Go `coreadapter.ParseUDPProbeAddr` (`nodemgt/coreadapter/chain_group.go`).
pub fn parse_udp_probe_addr(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    let (host, port) = split_host_port(raw)
        .ok_or_else(|| format!("nodemgt_udp_probe must be host:port, got {raw:?}"))?;
    if host.trim().is_empty() {
        return Err("nodemgt_udp_probe host is empty".to_string());
    }
    let n: i32 = port
        .parse()
        .map_err(|_| format!("nodemgt_udp_probe port is invalid: {port:?}"))?;
    if !(1..=65535).contains(&n) {
        return Err(format!("nodemgt_udp_probe port is invalid: {port:?}"));
    }
    Ok(join_host_port(host, port))
}

pub fn set_udp_probe(raw: &str) -> Result<(), String> {
    let addr = parse_udp_probe_addr(raw)?;
    *udp_probe_lock().write().unwrap() = addr;
    Ok(())
}

pub fn udp_probe() -> String {
    udp_probe_lock().read().unwrap().clone()
}

fn split_host_port(input: &str) -> Option<(&str, &str)> {
    if let Some(rest) = input.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after.strip_prefix(':')?;
        if port.is_empty() || host.contains('[') || host.contains(']') {
            return None;
        }
        Some((host, port))
    } else {
        let colon = input.rfind(':')?;
        let host = &input[..colon];
        let port = &input[colon + 1..];
        if host.contains(':') || host.contains('[') || host.contains(']') {
            return None;
        }
        Some((host, port))
    }
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
