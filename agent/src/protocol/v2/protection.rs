use chrono::{DateTime, Datelike, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

use super::firewall::FIREWALL_PROTO_TCP;
use super::jsonrpc::format_rfc3339_nano;

pub const CAPABILITY_SERVICE_PROTECTION: &str = "service_protection";
pub const SERVICE_PROTECTION_VERSION: i32 = 1;

pub const METHOD_AGENT_PROTECTION_PRECHECK: &str = "agent.protection.precheck";
pub const METHOD_AGENT_PROTECTION_UPGRADE: &str = "agent.protection.upgrade";
pub const METHOD_AGENT_PROTECTION_APPLY_CONFIG: &str = "agent.protection.applyConfig";
pub const METHOD_AGENT_PROTECTION_BAN: &str = "agent.protection.ban";
pub const METHOD_AGENT_PROTECTION_UNBAN: &str = "agent.protection.unban";
pub const METHOD_AGENT_PROTECTION_GROUP_SNAPSHOT: &str = "agent.protection.groupSnapshot";
pub const METHOD_AGENT_PROTECTION_PREVIEW: &str = "agent.protection.preview";
pub const METHOD_AGENT_PROTECTION_RESULT: &str = "agent.protection.result";
pub const METHOD_AGENT_PROTECTION_REPORT: &str = "agent.protection.report";

pub const PROTECTION_STATUS_OK: &str = "ok";
pub const PROTECTION_STATUS_ERROR: &str = "error";
pub const PROTECTION_STATUS_UNSUPPORTED: &str = "unsupported";

pub const PROTECTION_KIND_PRECHECK: &str = "precheck";
pub const PROTECTION_KIND_UPGRADE: &str = "upgrade";
pub const PROTECTION_KIND_APPLY_CONFIG: &str = "apply_config";
pub const PROTECTION_KIND_BAN: &str = "ban";
pub const PROTECTION_KIND_UNBAN: &str = "unban";
pub const PROTECTION_KIND_GROUP_SNAPSHOT: &str = "group_snapshot";
pub const PROTECTION_KIND_PREVIEW: &str = "preview";
pub const PROTECTION_KIND_REPORT: &str = "report";

pub const PROTECTION_MODE_OBSERVE: &str = "observe";
pub const PROTECTION_MODE_ENFORCE: &str = "enforce";

pub const PROTECTION_LOG_CADDY_JSON: &str = "caddy_json";
pub const PROTECTION_LOG_NGINX_COMBINED: &str = "nginx_combined";
pub const PROTECTION_LOG_NGINX_JSON: &str = "nginx_json";
pub const PROTECTION_LOG_SSHD: &str = "sshd";
pub const PROTECTION_JOURNAL_SSHD: &str = "journal:sshd";

pub const PROTECTION_DEPLOY_DIRECT: &str = "direct";
pub const PROTECTION_DEPLOY_PROXY: &str = "proxy";

pub const PROTECTION_REASON_PATH_SCAN: &str = "path_scan";
pub const PROTECTION_REASON_REQUEST_RATE: &str = "request_rate";
pub const PROTECTION_REASON_SSH_AUTH: &str = "ssh_auth";
pub const PROTECTION_REASON_SHARED: &str = "shared";

pub const PROTECTION_UPGRADE_PHASE_PRECHECK: &str = "precheck";
pub const PROTECTION_UPGRADE_PHASE_INSTALL: &str = "install";
pub const PROTECTION_UPGRADE_PHASE_ENABLE: &str = "enable";
pub const PROTECTION_UPGRADE_PHASE_VERIFY: &str = "verify";
pub const PROTECTION_UPGRADE_PHASE_READY: &str = "ready";
pub const PROTECTION_UPGRADE_PHASE_FAILED: &str = "failed";

pub const PROTECTION_BAN_ACTIVE: &str = "active";
pub const PROTECTION_BAN_EXPIRED: &str = "expired";
pub const PROTECTION_BAN_REVOKED: &str = "revoked";

pub const PROTECTION_DEFAULT_BAN_SEC: i32 = 600;
pub const PROTECTION_BAN_PERMANENT_SEC: i32 = -1;

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionFeatures {
    #[serde(default)]
    pub sets_timeout: bool,
    #[serde(default)]
    pub conn_limit: bool,
    #[serde(default)]
    pub meter: bool,
    #[serde(default)]
    pub nflog: bool,
    #[serde(default)]
    pub ipv4: bool,
    #[serde(default)]
    pub ipv6: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionCapability {
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub linux: bool,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub static_backend: String,
    #[serde(default)]
    pub nft_present: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nft_version: String,
    #[serde(default)]
    pub runtime_ready: bool,
    #[serde(default)]
    pub runtime_enabled: bool,
    #[serde(default)]
    pub can_install: bool,
    #[serde(default)]
    pub can_update: bool,
    #[serde(default)]
    pub can_enable_runtime: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package_manager: String,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub missing: Vec<String>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub conflicts: Vec<String>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub manual_hints: Vec<String>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub planned_steps: Vec<String>,
    #[serde(default)]
    pub features: ProtectionFeatures,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope_note: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sshd_log_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionLogSource {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub deploy_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_filter: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_addr: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionPolicy {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_addr: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub port: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub ban_duration_sec: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_id: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub syn_rate: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub syn_burst: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub conn_limit: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub request_window_sec: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub request_threshold: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub path_window_sec: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub path_threshold: i32,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub paths: Vec<String>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub path_status: Vec<i32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionConfig {
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub runtime_enabled: bool,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub whitelist: Vec<String>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub sources: Vec<ProtectionLogSource>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub policies: Vec<ProtectionPolicy>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub counter_reset_at: HashMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionBanReason {
    #[serde(default)]
    pub ban_id: String,
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_node: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_id: String,
    #[serde(default)]
    pub reason_type: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub observed_revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionGroupSnapshot {
    #[serde(default, rename = "group_id")]
    pub group: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub bans: Vec<ProtectionBanReason>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub revoked: HashMap<String, ProtectionRevoke>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionRevoke {
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reset_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionPreviewRecord {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ts: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub status: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionSourceStats {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_read_at: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub lag_ms: i64,
    #[serde(default)]
    pub parsed: u64,
    #[serde(default)]
    pub dropped: u64,
    #[serde(default)]
    pub errors: u64,
    #[serde(default)]
    pub queue_dropped: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionNflogSample {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub dport: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proto: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionRequest {
    #[serde(default)]
    pub request_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionUpgradeParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub op_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionApplyConfigParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub config: ProtectionConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionBanParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub reason: ProtectionBanReason,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub observed_revision: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionUnbanParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_id: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reset_at: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub local: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionGroupSnapshotParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub snapshot: ProtectionGroupSnapshot,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionPreviewParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub format: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub limit: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionResultParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub op_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub phase: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_id: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub group_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<ProtectionCapability>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub runtime_enabled: bool,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub applied_bans: Vec<ProtectionBanReason>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub preview: Vec<ProtectionPreviewRecord>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source_stats: Vec<ProtectionSourceStats>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub nflog: Vec<ProtectionNflogSample>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub package_installed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub runtime_applied: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub restored: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionReportParams {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub hits: Vec<ProtectionBanReason>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub executions: Vec<ProtectionBanReason>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source_stats: Vec<ProtectionSourceStats>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub nflog: Vec<ProtectionNflogSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<ProtectionCapability>,
    #[serde(default, rename = "config_revision", skip_serializing_if = "is_zero_u64")]
    pub config_rev: u64,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub group_applied: HashMap<String, u64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

pub fn normalize_protection_ip(raw: &str) -> Option<String> {
    let ip: IpAddr = raw.trim().parse().ok()?;
    match ip {
        IpAddr::V4(v4) => Some(v4.to_string()),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                Some(v4.to_string())
            } else {
                Some(v6.to_string())
            }
        }
    }
}

pub fn protection_ip_family(ip: &str) -> &'static str {
    let Ok(parsed) = ip.trim().parse::<IpAddr>() else {
        return "";
    };
    match parsed {
        IpAddr::V4(_) => "v4",
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => "v4",
        IpAddr::V6(_) => "v6",
    }
}

pub fn valid_protection_log_format(format: &str) -> bool {
    matches!(
        format.trim(),
        PROTECTION_LOG_CADDY_JSON
            | PROTECTION_LOG_NGINX_COMBINED
            | PROTECTION_LOG_NGINX_JSON
            | PROTECTION_LOG_SSHD
    )
}

pub fn is_protection_journal_path(path: &str) -> bool {
    path.trim() == PROTECTION_JOURNAL_SSHD
}

pub fn protection_auto_ban_reasons() -> Vec<&'static str> {
    vec![
        PROTECTION_REASON_PATH_SCAN,
        PROTECTION_REASON_REQUEST_RATE,
        PROTECTION_REASON_SSH_AUTH,
    ]
}

pub fn check_protection_ssh_sources(cfg: &ProtectionConfig) -> Result<(), String> {
    let mut sshd = Vec::new();
    let mut by_id: HashMap<&str, &ProtectionLogSource> = HashMap::new();
    for src in &cfg.sources {
        let id = src.id.trim();
        if !id.is_empty() {
            by_id.insert(id, src);
        }
        if src.format.trim() == PROTECTION_LOG_SSHD {
            sshd.push(src);
        }
    }
    if sshd.len() > 1 {
        return Err(
            "同一节点只能接入一条 SSH 日志，journal 和文件日志同时接会把一次失败计两次"
                .to_string(),
        );
    }
    for pol in &cfg.policies {
        let source_id = pol.source_id.trim();
        if let Some(src) = by_id.get(source_id) {
            if src.format.trim() == PROTECTION_LOG_SSHD {
                ssh_policy_matches_source(pol, src)?;
                continue;
            }
        }
        if !source_id.is_empty() || !policy_uses_log_detection(pol) || sshd.len() != 1 {
            continue;
        }
        if ssh_policy_matches_source(pol, sshd[0]).is_ok()
            || auto_log_source_covers_policy(&cfg.sources, pol)
        {
            continue;
        }
        return ssh_policy_matches_source(pol, sshd[0]);
    }
    Ok(())
}

fn policy_uses_log_detection(pol: &ProtectionPolicy) -> bool {
    pol.request_threshold > 0 && pol.request_window_sec > 0
}

fn ssh_policy_matches_source(
    pol: &ProtectionPolicy,
    src: &ProtectionLogSource,
) -> Result<(), String> {
    let proto_raw = pol.protocol.trim().to_ascii_lowercase();
    let proto = if proto_raw.is_empty() {
        FIREWALL_PROTO_TCP
    } else {
        proto_raw.as_str()
    };
    if proto != FIREWALL_PROTO_TCP {
        return Err("SSH 防护策略必须是 TCP".to_string());
    }
    if pol.port.trim() != src.bind_port.trim() {
        return Err("SSH 日志绑定端口必须与防护策略端口一致".to_string());
    }
    Ok(())
}

fn auto_log_source_covers_policy(sources: &[ProtectionLogSource], pol: &ProtectionPolicy) -> bool {
    for src in sources {
        let fmt = src.format.trim();
        if fmt.is_empty() || fmt == PROTECTION_LOG_SSHD {
            continue;
        }
        if src.bind_port.trim().is_empty() {
            continue;
        }
        if log_source_covers_policy(src, pol) {
            return true;
        }
    }
    false
}

fn log_source_covers_policy(src: &ProtectionLogSource, pol: &ProtectionPolicy) -> bool {
    if src.format.trim() == PROTECTION_LOG_SSHD {
        return ssh_policy_matches_source(pol, src).is_ok();
    }
    let proto_raw = pol.protocol.trim().to_ascii_lowercase();
    let proto = if proto_raw.is_empty() {
        FIREWALL_PROTO_TCP
    } else {
        proto_raw.as_str()
    };
    let bind_proto = src.bind_protocol.trim().to_ascii_lowercase();
    if !bind_proto.is_empty() && bind_proto != proto {
        return false;
    }
    let port = pol.port.trim();
    let bind_port = src.bind_port.trim();
    if bind_port.is_empty() || port.is_empty() || port == "*" {
        return true;
    }
    if bind_port.contains(',') {
        return false;
    }
    bind_port == port
}

pub fn protection_ban_never_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(9999, 12, 31, 23, 59, 59).unwrap()
}

pub fn normalize_protection_ban_sec(sec: i32) -> i32 {
    if sec < 0 {
        return PROTECTION_BAN_PERMANENT_SEC;
    }
    if sec == 0 {
        return PROTECTION_DEFAULT_BAN_SEC;
    }
    sec
}

pub fn protection_ban_never(exp: DateTime<Utc>) -> bool {
    exp.year() >= 9999
}

pub fn protection_ban_expiry(now: Option<DateTime<Utc>>, sec: i32) -> DateTime<Utc> {
    let sec = normalize_protection_ban_sec(sec);
    if sec < 0 {
        return protection_ban_never_at();
    }
    let base = now.unwrap_or_else(Utc::now);
    base + Duration::seconds(sec as i64)
}

pub fn format_protection_ban_expiry(now: Option<DateTime<Utc>>, sec: i32) -> String {
    format_rfc3339_nano(protection_ban_expiry(now, sec))
}
