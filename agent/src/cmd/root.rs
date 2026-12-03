use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::cmd::flags::{self, Config};
use crate::cmd::{check_mem, list_disk, memory, savedtoken, thp};
use crate::dnsresolver;
use crate::monitoring::netstatic;
use crate::monitoring::unit as monitoring;
use crate::relocate;
use crate::remotecontrol;
use crate::runtimeconfig;
use crate::server;
use crate::tasklog;
use crate::update;
use crate::utils;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subcommand {
    Root,
    CheckMem,
    ListDisk,
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagKind {
    Bool,
    String,
    Int,
    Float,
}

struct FlagSpec {
    long: &'static str,
    short: Option<char>,
    kind: FlagKind,
    hidden: bool,
    help: &'static str,
}

const FLAG_SPECS: &[FlagSpec] = &[
    FlagSpec { long: "token", short: Some('t'), kind: FlagKind::String, hidden: false, help: "API token" },
    FlagSpec { long: "endpoint", short: Some('e'), kind: FlagKind::String, hidden: false, help: "API endpoint" },
    FlagSpec { long: "auto-discovery", short: None, kind: FlagKind::String, hidden: true, help: "Legacy marker to read auto-discovery.json; registration is no longer available" },
    FlagSpec { long: "disable-auto-update", short: None, kind: FlagKind::Bool, hidden: false, help: "Disable automatic updates" },
    FlagSpec { long: "enable-remote-control", short: None, kind: FlagKind::Bool, hidden: false, help: "Enable remote control (terminal, files, exec, and MCP)" },
    FlagSpec { long: "disable-web-ssh", short: None, kind: FlagKind::Bool, hidden: true, help: "Deprecated; use --enable-remote-control" },
    FlagSpec { long: "interval", short: Some('i'), kind: FlagKind::Float, hidden: false, help: "Interval in seconds" },
    FlagSpec { long: "ignore-unsafe-cert", short: Some('u'), kind: FlagKind::Bool, hidden: false, help: "Ignore unsafe certificate errors" },
    FlagSpec { long: "max-retries", short: Some('r'), kind: FlagKind::Int, hidden: false, help: "Maximum number of retries" },
    FlagSpec { long: "reconnect-interval", short: Some('c'), kind: FlagKind::Int, hidden: false, help: "Reconnect interval in seconds" },
    FlagSpec { long: "info-report-interval", short: None, kind: FlagKind::Int, hidden: false, help: "Interval in minutes for reporting basic info" },
    FlagSpec { long: "include-nics", short: None, kind: FlagKind::String, hidden: false, help: "Comma-separated list of network interfaces to include" },
    FlagSpec { long: "exclude-nics", short: None, kind: FlagKind::String, hidden: false, help: "Comma-separated list of network interfaces to exclude" },
    FlagSpec { long: "include-mountpoint", short: None, kind: FlagKind::String, hidden: false, help: "Semicolon-separated list of mount points to include for disk statistics" },
    FlagSpec { long: "month-rotate", short: None, kind: FlagKind::Int, hidden: false, help: "Month reset for network statistics (0 to disable)" },
    FlagSpec { long: "month-rotate-time", short: None, kind: FlagKind::String, hidden: false, help: "Traffic reset time of day (HH:MM:SS); empty is 00:00:00" },
    FlagSpec { long: "month-rotate-timezone", short: None, kind: FlagKind::String, hidden: false, help: "IANA timezone for traffic reset; empty is Asia/Shanghai" },
    FlagSpec { long: "cf-access-client-id", short: None, kind: FlagKind::String, hidden: false, help: "Cloudflare Access service-token Client ID" },
    FlagSpec { long: "cf-access-client-secret", short: None, kind: FlagKind::String, hidden: false, help: "Cloudflare Access service-token Client Secret" },
    FlagSpec { long: "memory-include-cache", short: None, kind: FlagKind::Bool, hidden: false, help: "Include cache/buffer in memory usage" },
    FlagSpec { long: "memory-exclude-bcf", short: None, kind: FlagKind::Bool, hidden: false, help: "Use \"raminfo.Used = v.Total - v.Free - v.Buffers - v.Cached\" calculation for memory usage" },
    FlagSpec { long: "custom-dns", short: None, kind: FlagKind::String, hidden: false, help: "Custom DNS server to use (e.g. 8.8.8.8, 114.114.114.114). By default, the program uses the system DNS resolver." },
    FlagSpec { long: "gpu", short: None, kind: FlagKind::Bool, hidden: false, help: "Enable detailed GPU monitoring (usage, memory, multi-GPU support)" },
    FlagSpec { long: "show-warning", short: None, kind: FlagKind::Bool, hidden: true, help: "Deprecated; ignored" },
    FlagSpec { long: "custom-ipv4", short: None, kind: FlagKind::String, hidden: false, help: "Custom IPv4 address to use" },
    FlagSpec { long: "custom-ipv6", short: None, kind: FlagKind::String, hidden: false, help: "Custom IPv6 address to use" },
    FlagSpec { long: "get-ip-addr-from-nic", short: None, kind: FlagKind::Bool, hidden: false, help: "Get IP address from network interface" },
    FlagSpec { long: "config", short: None, kind: FlagKind::String, hidden: false, help: "Path to the configuration file" },
    FlagSpec { long: "protocol-version", short: None, kind: FlagKind::Int, hidden: false, help: "Report protocol version (2 only)" },
    FlagSpec { long: "disable-compression", short: None, kind: FlagKind::Bool, hidden: false, help: "Disable v2 gzip/permessage-deflate compression" },
    FlagSpec { long: "prefer-ip-version", short: None, kind: FlagKind::String, hidden: false, help: "Prefer IP version for dashboard connections: 4 or 6" },
    FlagSpec { long: "nodemgt-udp-probe", short: None, kind: FlagKind::String, hidden: false, help: "UDP echo host:port for node-management health probes" },
];

#[derive(Debug, Clone, Default)]
pub struct ParsedCli {
    pub subcommand: Option<Subcommand>,
    pub explicit_flags: Vec<(String, String)>,
}

impl ParsedCli {
    pub fn flag_changed(&self, name: &str) -> bool {
        self.explicit_flags.iter().any(|(k, _)| k == name)
    }

    pub fn subcommand_or_root(&self) -> Subcommand {
        self.subcommand.unwrap_or(Subcommand::Root)
    }
}

fn find_long(name: &str) -> Option<&'static FlagSpec> {
    FLAG_SPECS.iter().find(|s| s.long == name)
}

fn find_short(ch: char) -> Option<&'static FlagSpec> {
    FLAG_SPECS.iter().find(|s| s.short == Some(ch))
}

/// Strips legacy deprecated flags (`-autoUpdate`, `-memory-mode-available`) matching Go `cmd.Execute`.
pub fn strip_deprecated_args(raw_args: &[String]) -> Vec<String> {
    let mut args = raw_args.to_vec();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-autoUpdate" || args[i] == "--autoUpdate" {
            eprintln!(
                "WARNING: The -autoUpdate flag is deprecated in version 0.0.9 and later. Use --disable-auto-update to configure auto-update behavior."
            );
            args.remove(i);
            continue;
        }
        if args[i] == "-memory-mode-available" || args[i] == "--memory-mode-available" {
            eprintln!(
                "WARNING: The --memory-mode-available flag is deprecated in version 1.0.70 and later. Use --memory-include-cache to report memory usage including cache/buffer."
            );
            args.remove(i);
            continue;
        }
        i += 1;
    }
    args
}

/// Parses CLI arguments using Cobra/pflag semantics (including `ParseErrorsWhitelist.UnknownFlags = true`).
pub fn parse_cli_args(args: &[String], config: &mut Config) -> Result<ParsedCli, String> {
    let mut parsed = ParsedCli::default();
    let mut i = 0;
    let mut after_double_dash = false;
    let mut seen_positional = false;

    while i < args.len() {
        let arg = &args[i];
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }

        if after_double_dash || !arg.starts_with('-') || arg == "-" {
            if !after_double_dash && !seen_positional && parsed.subcommand.is_none() {
                match arg.as_str() {
                    "check-mem" => parsed.subcommand = Some(Subcommand::CheckMem),
                    "list-disk" => parsed.subcommand = Some(Subcommand::ListDisk),
                    "help" => parsed.subcommand = Some(Subcommand::Help),
                    _ => {}
                }
            }
            seen_positional = true;
            i += 1;
            continue;
        }

        if arg == "-h" || arg == "--help" {
            parsed.subcommand = Some(Subcommand::Help);
            i += 1;
            continue;
        }

        if let Some(long_part) = arg.strip_prefix("--") {
            let (name, inline_val) = match long_part.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long_part, None),
            };
            let Some(spec) = find_long(name) else {
                // UnknownFlags = true: skip unknown flag and any non-flag argument token
                // matching pflag stripUnknownFlagValue.
                if inline_val.is_none()
                    && i + 1 < args.len()
                    && !args[i + 1].starts_with('-')
                {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            };
            let val_str = match (spec.kind, inline_val) {
                (FlagKind::Bool, Some(v)) => v.to_string(),
                (FlagKind::Bool, None) => "true".to_string(),
                (_, Some(v)) => v.to_string(),
                (_, None) => {
                    if i + 1 >= args.len() {
                        return Err(format!("flag needs an argument: --{name}"));
                    }
                    i += 1;
                    args[i].clone()
                }
            };
            apply_flag_value(config, spec.long, &val_str)?;
            parsed
                .explicit_flags
                .push((spec.long.to_string(), val_str));
            i += 1;
            continue;
        }

        // Single-dash flags: support short flags (`-t val`, `-t=val`, `-tval`, `-u`, `-ut val`)
        // as well as single-dash unknown flags cleanly skipped.
        let short_part = &arg[1..];
        let mut chars = short_part.chars();
        let Some(first) = chars.next() else {
            i += 1;
            continue;
        };
        let rest = chars.as_str();

        // Check if someone passed `-long-flag` or unknown short flag (`-x bar`).
        let Some(spec) = find_short(first) else {
            if rest.is_empty()
                && first != 'h'
                && i + 1 < args.len()
                && !args[i + 1].starts_with('-')
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        };

        match spec.kind {
            FlagKind::Bool => {
                if let Some(eq_val) = rest.strip_prefix('=') {
                    apply_flag_value(config, spec.long, eq_val)?;
                    parsed
                        .explicit_flags
                        .push((spec.long.to_string(), eq_val.to_string()));
                } else if rest.is_empty() {
                    apply_flag_value(config, spec.long, "true")?;
                    parsed
                        .explicit_flags
                        .push((spec.long.to_string(), "true".to_string()));
                } else {
                    // Combined short flags like `-uh` or `-ut mytoken`
                    apply_flag_value(config, spec.long, "true")?;
                    parsed
                        .explicit_flags
                        .push((spec.long.to_string(), "true".to_string()));
                    let mut rem = rest;
                    while let Some(ch) = rem.chars().next() {
                        rem = &rem[ch.len_utf8()..];
                        if ch == 'h' {
                            parsed.subcommand = Some(Subcommand::Help);
                        } else if let Some(next_spec) = find_short(ch) {
                            if next_spec.kind == FlagKind::Bool {
                                if let Some(eq_val) = rem.strip_prefix('=') {
                                    apply_flag_value(config, next_spec.long, eq_val)?;
                                    parsed
                                        .explicit_flags
                                        .push((next_spec.long.to_string(), eq_val.to_string()));
                                    break;
                                }
                                apply_flag_value(config, next_spec.long, "true")?;
                                parsed
                                    .explicit_flags
                                    .push((next_spec.long.to_string(), "true".to_string()));
                            } else {
                                let val_str = if let Some(eq_val) = rem.strip_prefix('=') {
                                    eq_val.to_string()
                                } else if !rem.is_empty() {
                                    rem.to_string()
                                } else {
                                    if i + 1 >= args.len() {
                                        return Err(format!("flag needs an argument: -{ch}"));
                                    }
                                    i += 1;
                                    args[i].clone()
                                };
                                apply_flag_value(config, next_spec.long, &val_str)?;
                                parsed
                                    .explicit_flags
                                    .push((next_spec.long.to_string(), val_str));
                                break;
                            }
                        } else {
                            // Stop scanning on unknown clustered short flag character (e.g. `-uXt`).
                            break;
                        }
                    }
                }
            }
            _ => {
                let val_str = if let Some(eq_val) = rest.strip_prefix('=') {
                    eq_val.to_string()
                } else if !rest.is_empty() {
                    rest.to_string()
                } else {
                    if i + 1 >= args.len() {
                        return Err(format!("flag needs an argument: -{first}"));
                    }
                    i += 1;
                    args[i].clone()
                };
                apply_flag_value(config, spec.long, &val_str)?;
                parsed
                    .explicit_flags
                    .push((spec.long.to_string(), val_str));
            }
        }
        i += 1;
    }

    Ok(parsed)
}

/// Parses a boolean string identically to Go `strconv.ParseBool`.
pub fn parse_go_bool(s: &str) -> Result<bool, String> {
    match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        _ => Err(format!("invalid boolean value {s:?}")),
    }
}

pub fn apply_flag_value(config: &mut Config, name: &str, value: &str) -> Result<(), String> {
    match name {
        "token" => config.token = value.to_string(),
        "endpoint" => config.endpoint = value.to_string(),
        "auto-discovery" => config.auto_discovery_key = value.to_string(),
        "disable-auto-update" => config.disable_auto_update = parse_go_bool(value.trim())?,
        "enable-remote-control" => config.remote_control_enabled = parse_go_bool(value.trim())?,
        "disable-web-ssh" => config.disable_web_ssh = parse_go_bool(value.trim())?,
        "interval" => {
            config.interval = value
                .trim()
                .parse::<f64>()
                .map_err(|e| format!("invalid interval {value:?}: {e}"))?
        }
        "ignore-unsafe-cert" => config.ignore_unsafe_cert = parse_go_bool(value.trim())?,
        "max-retries" => {
            config.max_retries = value
                .trim()
                .parse::<i32>()
                .map_err(|e| format!("invalid max-retries {value:?}: {e}"))?
        }
        "reconnect-interval" => {
            config.reconnect_interval = value
                .trim()
                .parse::<i32>()
                .map_err(|e| format!("invalid reconnect-interval {value:?}: {e}"))?
        }
        "info-report-interval" => {
            config.info_report_interval = value
                .trim()
                .parse::<i32>()
                .map_err(|e| format!("invalid info-report-interval {value:?}: {e}"))?
        }
        "include-nics" => config.include_nics = value.to_string(),
        "exclude-nics" => config.exclude_nics = value.to_string(),
        "include-mountpoint" => config.include_mountpoints = value.to_string(),
        "month-rotate" => {
            config.month_rotate = value
                .trim()
                .parse::<i32>()
                .map_err(|e| format!("invalid month-rotate {value:?}: {e}"))?
        }
        "month-rotate-time" => config.month_rotate_time = value.to_string(),
        "month-rotate-timezone" => config.month_rotate_timezone = value.to_string(),
        "cf-access-client-id" => config.cf_access_client_id = value.to_string(),
        "cf-access-client-secret" => config.cf_access_client_secret = value.to_string(),
        "memory-include-cache" => config.memory_include_cache = parse_go_bool(value.trim())?,
        "memory-exclude-bcf" => config.memory_report_raw_used = parse_go_bool(value.trim())?,
        "custom-dns" => config.custom_dns = value.to_string(),
        "gpu" => config.enable_gpu = parse_go_bool(value.trim())?,
        "show-warning" => config.show_warning = parse_go_bool(value.trim())?,
        "custom-ipv4" => config.custom_ipv4 = value.to_string(),
        "custom-ipv6" => config.custom_ipv6 = value.to_string(),
        "get-ip-addr-from-nic" => config.get_ip_addr_from_nic = parse_go_bool(value.trim())?,
        "config" => config.config_file = value.to_string(),
        "protocol-version" => {
            config.protocol_version = value
                .trim()
                .parse::<i32>()
                .map_err(|e| format!("invalid protocol-version {value:?}: {e}"))?
        }
        "disable-compression" => config.disable_compression = parse_go_bool(value.trim())?,
        "prefer-ip-version" => config.prefer_ip_version = value.to_string(),
        "nodemgt-udp-probe" => config.nodemgt_udp_probe = value.to_string(),
        _ => {}
    }
    Ok(())
}

pub struct RemoteControlHooks {
    pub persist_migrated: Box<dyn Fn(&Path, bool) -> Result<(), String>>,
    pub state_path: Box<dyn Fn() -> Option<PathBuf>>,
    pub looks_like_prior_host_install: Box<dyn Fn() -> bool>,
    pub env_lookup: Box<dyn Fn(&str) -> Option<String>>,
}

impl Default for RemoteControlHooks {
    fn default() -> Self {
        Self {
            persist_migrated: Box::new(persist_migrated_remote_control),
            state_path: Box::new(default_remote_control_state_path),
            looks_like_prior_host_install: Box::new(relocate::looks_like_prior_host_install),
            env_lookup: Box::new(|k| std::env::var(k).ok()),
        }
    }
}

pub fn load_effective_config(parsed: &ParsedCli, config: &mut Config) -> Result<(), String> {
    load_effective_config_with_hooks(parsed, config, &RemoteControlHooks::default())
}

pub fn load_effective_config_with_hooks(
    parsed: &ParsedCli,
    config: &mut Config,
    hooks: &RemoteControlHooks,
) -> Result<(), String> {
    let mut config_path = config.config_file.clone();
    if let Some(env_path) = (hooks.env_lookup)("AGENT_CONFIG_FILE") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            config_path = trimmed.to_string();
        }
    }
    for (name, value) in &parsed.explicit_flags {
        if name == "config" {
            config_path = value.clone();
        }
    }

    let mut file_bytes: Vec<u8> = Vec::new();
    if !config_path.is_empty() {
        file_bytes = fs::read(&config_path)
            .map_err(|e| format!("failed to read config file: {e}"))?;
        apply_json_config(&file_bytes, config)
            .map_err(|e| format!("failed to parse config file: {e}"))?;
    }

    load_from_env(config, &*hooks.env_lookup);

    for (name, value) in &parsed.explicit_flags {
        apply_flag_value(config, name, value)
            .map_err(|e| format!("failed to restore command line flag --{name}: {e}"))?;
    }

    apply_remote_control_config(parsed, config, &file_bytes, &config_path, hooks)
}

fn apply_json_config(file_bytes: &[u8], config: &mut Config) -> Result<(), String> {
    let raw: Map<String, Value> =
        serde_json::from_slice(file_bytes).map_err(|e| e.to_string())?;
    let non_finite_interval = if config.interval.is_finite() {
        None
    } else {
        Some(config.interval)
    };
    let mut serializable = config.clone();
    if non_finite_interval.is_some() {
        serializable.interval = 0.0;
    }
    let mut base = serde_json::to_value(&serializable)
        .map_err(|e| e.to_string())?
        .as_object()
        .cloned()
        .unwrap_or_default();
    let json_set_interval = raw.get("interval").is_some_and(|v| !v.is_null());
    for (k, v) in raw {
        if !v.is_null() {
            base.insert(k, v);
        }
    }
    let mut merged: Config =
        serde_json::from_value(Value::Object(base)).map_err(|e| e.to_string())?;
    if !json_set_interval {
        if let Some(orig) = non_finite_interval {
            merged.interval = orig;
        }
    }
    *config = merged;
    Ok(())
}

pub fn load_from_env<F>(config: &mut Config, env_lookup: F)
where
    F: Fn(&str) -> Option<String>,
{
    let get = |k: &str| -> Option<String> {
        let v = env_lookup(k)?;
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    };

    if let Some(v) = get("AGENT_AUTO_DISCOVERY_KEY") {
        config.auto_discovery_key = v;
    }
    if let Some(v) = get("AGENT_DISABLE_AUTO_UPDATE") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.disable_auto_update = b;
        }
    }
    if let Some(v) = get("AGENT_REMOTE_CONTROL_ENABLED") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.remote_control_enabled = b;
        }
    }
    if let Some(v) = get("AGENT_DISABLE_WEB_SSH") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.disable_web_ssh = b;
        }
    }
    if let Some(v) = get("AGENT_MEMORY_MODE_AVAILABLE") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.memory_mode_available = b;
        }
    }
    if let Some(v) = get("AGENT_TOKEN") {
        config.token = v;
    }
    if let Some(v) = get("AGENT_ENDPOINT") {
        config.endpoint = v;
    }
    if let Some(v) = get("AGENT_INTERVAL") {
        if let Ok(f) = v.parse::<f64>() {
            config.interval = f;
        }
    }
    if let Some(v) = get("AGENT_IGNORE_UNSAFE_CERT") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.ignore_unsafe_cert = b;
        }
    }
    if let Some(v) = get("AGENT_MAX_RETRIES") {
        if let Ok(n) = v.parse::<i32>() {
            config.max_retries = n;
        }
    }
    if let Some(v) = get("AGENT_RECONNECT_INTERVAL") {
        if let Ok(n) = v.parse::<i32>() {
            config.reconnect_interval = n;
        }
    }
    if let Some(v) = get("AGENT_INFO_REPORT_INTERVAL") {
        if let Ok(n) = v.parse::<i32>() {
            config.info_report_interval = n;
        }
    }
    if let Some(v) = get("AGENT_INCLUDE_NICS") {
        config.include_nics = v;
    }
    if let Some(v) = get("AGENT_EXCLUDE_NICS") {
        config.exclude_nics = v;
    }
    if let Some(v) = get("AGENT_INCLUDE_MOUNTPOINTS") {
        config.include_mountpoints = v;
    }
    if let Some(v) = get("AGENT_MONTH_ROTATE") {
        if let Ok(n) = v.parse::<i32>() {
            config.month_rotate = n;
        }
    }
    if let Some(v) = get("AGENT_MONTH_ROTATE_TIME") {
        config.month_rotate_time = v;
    }
    if let Some(v) = get("AGENT_MONTH_ROTATE_TIMEZONE") {
        config.month_rotate_timezone = v;
    }
    if let Some(v) = get("AGENT_CF_ACCESS_CLIENT_ID") {
        config.cf_access_client_id = v;
    }
    if let Some(v) = get("AGENT_CF_ACCESS_CLIENT_SECRET") {
        config.cf_access_client_secret = v;
    }
    if let Some(v) = get("AGENT_MEMORY_INCLUDE_CACHE") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.memory_include_cache = b;
        }
    }
    if let Some(v) = get("AGENT_MEMORY_REPORT_RAW_USED") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.memory_report_raw_used = b;
        }
    }
    if let Some(v) = get("AGENT_CUSTOM_DNS") {
        config.custom_dns = v;
    }
    if let Some(v) = get("AGENT_ENABLE_GPU") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.enable_gpu = b;
        }
    }
    if let Some(v) = get("AGENT_SHOW_WARNING") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.show_warning = b;
        }
    }
    if let Some(v) = get("AGENT_CUSTOM_IPV4") {
        config.custom_ipv4 = v;
    }
    if let Some(v) = get("AGENT_CUSTOM_IPV6") {
        config.custom_ipv6 = v;
    }
    if let Some(v) = get("AGENT_GET_IP_ADDR_FROM_NIC") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.get_ip_addr_from_nic = b;
        }
    }
    if let Some(v) = get("HOST_PROC") {
        config.host_proc = v;
    }
    if let Some(v) = get("AGENT_CONFIG_FILE") {
        config.config_file = v;
    }
    if let Some(v) = get("AGENT_PROTOCOL_VERSION") {
        if let Ok(n) = v.parse::<i32>() {
            config.protocol_version = n;
        }
    }
    if let Some(v) = get("AGENT_DISABLE_COMPRESSION") {
        if let Ok(b) = parse_go_bool(v.trim()) {
            config.disable_compression = b;
        }
    }
    if let Some(v) = get("AGENT_PREFER_IP_VERSION") {
        config.prefer_ip_version = v;
    }
    if let Some(v) = get("AGENT_NODEMGT_UDP_PROBE") {
        config.nodemgt_udp_probe = v;
    }
}

pub fn persist_migrated_remote_control(config_path: &Path, enabled: bool) -> Result<(), String> {
    let data = fs::read(config_path).map_err(|e| e.to_string())?;
    let mut raw: Map<String, Value> =
        serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    raw.insert("remote_control_enabled".to_string(), Value::Bool(enabled));
    raw.remove("disable_web_ssh");
    let mut out = serde_json::to_vec_pretty(&raw).map_err(|e| e.to_string())?;
    out.push(b'\n');
    remotecontrol::write_file_atomic(config_path, &out, 0o600).map_err(|e| e.to_string())
}

pub fn default_remote_control_state_path() -> Option<PathBuf> {
    let mut exe = std::env::current_exe().ok()?;
    if let Ok(resolved) = fs::canonicalize(&exe) {
        exe = resolved;
    }
    remotecontrol::path_for_executable(&exe)
}

fn json_has_key(file_bytes: &[u8], key: &str) -> bool {
    if file_bytes.is_empty() {
        return false;
    }
    let Ok(raw) = serde_json::from_slice::<HashMap<String, Value>>(file_bytes) else {
        return false;
    };
    raw.contains_key(key)
}

fn env_value_present(env_lookup: &dyn Fn(&str) -> Option<String>, key: &str) -> bool {
    env_lookup(key)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

fn apply_remote_control_config(
    parsed: &ParsedCli,
    config: &mut Config,
    file_bytes: &[u8],
    config_path: &str,
    hooks: &RemoteControlHooks,
) -> Result<(), String> {
    let enable_flag_set = parsed.flag_changed("enable-remote-control");
    let disable_flag_set = parsed.flag_changed("disable-web-ssh");
    let enable_present = enable_flag_set
        || env_value_present(&*hooks.env_lookup, "AGENT_REMOTE_CONTROL_ENABLED")
        || json_has_key(file_bytes, "remote_control_enabled");
    let disable_present = disable_flag_set
        || env_value_present(&*hooks.env_lookup, "AGENT_DISABLE_WEB_SSH")
        || json_has_key(file_bytes, "disable_web_ssh");

    if enable_present {
        if !config_path.is_empty() && json_has_key(file_bytes, "disable_web_ssh") {
            (hooks.persist_migrated)(Path::new(config_path), config.remote_control_enabled)
                .map_err(|e| format!("persist remote_control_enabled: {e}"))?;
        }
        return Ok(());
    }
    if disable_present {
        config.remote_control_enabled = !config.disable_web_ssh;
        if !config_path.is_empty() && json_has_key(file_bytes, "disable_web_ssh") {
            (hooks.persist_migrated)(Path::new(config_path), config.remote_control_enabled)
                .map_err(|e| format!("persist remote_control_enabled: {e}"))?;
        }
        return Ok(());
    }
    let state_path = (hooks.state_path)();
    if let Some(ref sp) = state_path {
        if let Some(enabled) =
            remotecontrol::read(sp).map_err(|e| format!("read remote-control state: {e}"))?
        {
            config.remote_control_enabled = enabled;
            return Ok(());
        }
    }
    if (hooks.looks_like_prior_host_install)() {
        config.remote_control_enabled = true;
        if let Some(ref sp) = state_path {
            if let Err(err) = remotecontrol::write_atomic(sp, true) {
                eprintln!(
                    "failed to persist remote-control state for prior host install: {err}"
                );
            }
        }
        return Ok(());
    }
    config.remote_control_enabled = false;
    Ok(())
}

pub fn validate_runtime_config(config: &Config) -> Result<(), String> {
    if !config.interval.is_finite()
        || config.interval <= 0.0
        || std::time::Duration::try_from_secs_f64(config.interval).is_err()
    {
        return Err(format!(
            "invalid reporting interval {}: expected a value greater than 0",
            config.interval
        ));
    }
    if config.reconnect_interval <= 0 {
        return Err(format!(
            "invalid reconnect interval {}: expected a value greater than 0",
            config.reconnect_interval
        ));
    }
    if config.info_report_interval <= 0 {
        return Err(format!(
            "invalid info report interval {}: expected a value greater than 0",
            config.info_report_interval
        ));
    }
    if config.max_retries < 0 {
        return Err(format!(
            "invalid max retries {}: expected a non-negative value",
            config.max_retries
        ));
    }
    if config.month_rotate < 0 || config.month_rotate > 31 {
        return Err(format!(
            "invalid month rotate day {}: expected 0 or a day from 1 to 31",
            config.month_rotate
        ));
    }
    if !config.month_rotate_time.trim().is_empty() {
        utils::parse_reset_clock(&config.month_rotate_time)
            .map_err(|_| format!("invalid month rotate time {:?}", config.month_rotate_time))?;
    }
    if !config.month_rotate_timezone.trim().is_empty() {
        utils::load_timezone(&config.month_rotate_timezone).map_err(|_| {
            format!(
                "invalid month rotate timezone {:?}",
                config.month_rotate_timezone
            )
        })?;
    }
    if config.protocol_version != 0 && config.protocol_version != 2 {
        return Err(format!(
            "invalid protocol version {}: Lite agent only supports protocol 2",
            config.protocol_version
        ));
    }
    if !config.prefer_ip_version.is_empty()
        && config.prefer_ip_version != "4"
        && config.prefer_ip_version != "6"
    {
        return Err(format!(
            "invalid preferred IP version {:?}: expected 4 or 6",
            config.prefer_ip_version
        ));
    }
    if config.cf_access_client_id.is_empty() != config.cf_access_client_secret.is_empty() {
        return Err(
            "Cloudflare Access client ID and client secret must be configured together".to_string(),
        );
    }
    flags::parse_udp_probe_addr(&config.nodemgt_udp_probe)?;
    Ok(())
}

pub fn print_help() {
    println!("Lite-Plus agent\n");
    println!("Usage:");
    println!("  Lite-Plus-agent [flags]");
    println!("  Lite-Plus-agent [command]\n");
    println!("Available Commands:");
    println!("  check-mem   Check memory usage");
    println!("  list-disk   List all physical disks");
    println!("  help        Help about any command\n");
    println!("Flags:");
    for spec in FLAG_SPECS {
        if spec.hidden {
            continue;
        }
        if let Some(s) = spec.short {
            println!("  -{s}, --{:<26} {}", spec.long, spec.help);
        } else {
            println!("      --{:<26} {}", spec.long, spec.help);
        }
    }
}

pub fn execute() {
    thp::disable_transparent_huge_pages();
    dnsresolver::ensure_crypto_provider();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let cleaned = strip_deprecated_args(&raw_args);

    let mut config = Config::default();
    let parsed = match parse_cli_args(&cleaned, &mut config) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    match parsed.subcommand_or_root() {
        Subcommand::Help => {
            print_help();
            return;
        }
        Subcommand::CheckMem => {
            flags::set_global(config);
            check_mem::run();
            return;
        }
        Subcommand::ListDisk => {
            flags::set_global(config);
            list_disk::run();
            return;
        }
        Subcommand::Root => {}
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(memory::detect_effective_cpus())
        .enable_all()
        .build()
        .expect("build tokio runtime");

    if let Err(err) = rt.block_on(run_root(&parsed, config)) {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

async fn run_root(parsed: &ParsedCli, mut config: Config) -> Result<(), String> {
    load_effective_config(parsed, &mut config)?;
    if config.protocol_version == 0 {
        config.protocol_version = 2;
    }
    validate_runtime_config(&config)?;
    flags::set_udp_probe(&config.nodemgt_udp_probe)?;
    if config.nodemgt_udp_probe.is_empty() {
        eprintln!(
            "nodemgt UDP probe not configured; UDP-only failover stays pending until nodemgt_udp_probe / AGENT_NODEMGT_UDP_PROBE is a reachable host:port echo target"
        );
    } else {
        eprintln!("nodemgt UDP probe {}", flags::udp_probe());
    }

    savedtoken::apply_saved_agent_token(&mut config)
        .map_err(|e| format!("load saved node token: {e}"))?;
    flags::set_global(config.clone());

    match relocate::relocate_if_needed() {
        Ok(true) => {
            eprintln!("layout relocation handed off to Lite-Plus-agent");
            std::process::exit(0);
        }
        Ok(false) => {}
        Err(err) => {
            eprintln!("layout relocation failed; continuing on the current path: {err}");
        }
    }

    let task_log = tasklog::open(tasklog::path_for_config(&config.config_file))
        .map_err(|e| format!("open task log: {e}"))?;
    server::set_task_log(task_log);

    runtimeconfig::initialize(runtimeconfig::State {
        month_rotate: config.month_rotate,
        month_rotate_time: config.month_rotate_time.clone(),
        month_rotate_timezone: config.month_rotate_timezone.clone(),
        interval: config.interval,
        include_nics: config.include_nics.clone(),
        exclude_nics: config.exclude_nics.clone(),
        include_mountpoints: config.include_mountpoints.clone(),
        memory_include_cache: config.memory_include_cache,
        enable_gpu: config.enable_gpu,
    });

    spawn_shutdown_signal_handler();

    if config.month_rotate != 0 {
        netstatic::set_reset_clock(
            config.month_rotate,
            &config.month_rotate_time,
            &config.month_rotate_timezone,
        );
        if let Err(err) = netstatic::start_or_continue() {
            eprintln!("Failed to start netstatic monitoring: {err}");
        }
        let nics = match monitoring::interface_list() {
            Ok(v) => v,
            Err(err) => {
                eprintln!("Failed to get interface list for netstatic: {err}");
                Vec::new()
            }
        };
        if let Err(err) = netstatic::set_new_config(netstatic::NetStaticConfig {
            nics: Some(nics),
            ..Default::default()
        }) {
            eprintln!("Failed to set netstatic config: {err}");
        }
    }

    eprintln!("Lite-Plus Agent {}", update::CURRENT_VERSION);
    eprintln!("Github Repo: {}", update::REPO);

    // Firewall MUST be restored and watched before auto-update check so reboot has no open window.
    server::restore_persisted_firewall();
    tokio::spawn(server::watch_persisted_firewall());

    if !config.custom_dns.is_empty() {
        dnsresolver::set_custom_dns_server(&config.custom_dns);
        eprintln!("Using custom DNS server: {}", config.custom_dns);
    } else {
        eprintln!("Using system default DNS resolver");
    }

    server::start_task_recovery();
    server::start_nodemgt_runtime(&config.config_file).await;

    match monitoring::disk_list() {
        Ok(disk_list) => eprintln!("Monitoring Mountpoints: {disk_list:?}"),
        Err(err) => eprintln!("Failed to get disk list: {err}"),
    }
    match monitoring::interface_list() {
        Ok(interface_list) => eprintln!("Monitoring Interfaces: {interface_list:?}"),
        Err(err) => eprintln!("Failed to get interface list: {err}"),
    }

    if config.disable_auto_update {
        eprintln!("Automatic updates are disabled by configuration.");
    } else {
        let mut initial_update_failed = false;
        if let Err(err) = update::check_and_update().await {
            eprintln!("[ERROR] {err}");
            initial_update_failed = true;
        }
        tokio::spawn(update::do_update_works(initial_update_failed));
    }

    tokio::spawn(server::do_upload_basic_info_works());
    tokio::spawn(server::do_runtime_config_state_upload_works());

    loop {
        server::update_basic_info().await;
        server::establish_websocket_connection().await;
    }
}

fn spawn_shutdown_signal_handler() {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        eprintln!("shutting down gracefully...");
        server::stop_task_recovery();
        let _ = netstatic::stop();
        server::stop_nodemgt_runtime();
        std::process::exit(0);
    });
}
