use serde::{Deserialize, Serialize};

pub const FIREWALL_ACTION_ALLOW: &str = "allow";
pub const FIREWALL_ACTION_DENY: &str = "deny";
pub const FIREWALL_PROTO_TCP: &str = "tcp";
pub const FIREWALL_PROTO_UDP: &str = "udp";
pub const FIREWALL_PROTO_BOTH: &str = "both";
pub const FIREWALL_STACK_V4: &str = "v4";
pub const FIREWALL_STACK_V6: &str = "v6";

pub const FIREWALL_ORIGIN_WEB: &str = "web";
pub const FIREWALL_ORIGIN_IMPORTED: &str = "imported";
pub const FIREWALL_ORIGIN_INBOUND: &str = "inbound";
pub const FIREWALL_ORIGIN_FILE: &str = "file";
pub const FIREWALL_ORIGIN_HOST: &str = "host";
pub const FIREWALL_ORIGIN_KEEP: &str = "keep";

pub const FIREWALL_BACKEND_NFT: &str = "nft";
pub const FIREWALL_BACKEND_IPTABLES: &str = "iptables";
pub const FIREWALL_BACKEND_UFW: &str = "ufw";
pub const FIREWALL_BACKEND_FIREWALLD: &str = "firewalld";
pub const FIREWALL_BACKEND_WINDOWS: &str = "windows";
pub const FIREWALL_BACKEND_NONE: &str = "none";

pub const FIREWALL_STATUS_OK: &str = "ok";
pub const FIREWALL_STATUS_ERROR: &str = "error";
pub const FIREWALL_STATUS_UNSUPPORTED: &str = "unsupported";
pub const FIREWALL_STATUS_ROLLED_BACK: &str = "rolled_back";
pub const FIREWALL_KIND_SNAPSHOT: &str = "snapshot";
pub const FIREWALL_KIND_APPLY: &str = "apply";
pub const FIREWALL_KIND_ADOPT: &str = "adopt";
pub const FIREWALL_KIND_INSTALL: &str = "install";

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default)]
    pub stack: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub inbound_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_key: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallIntent {
    #[serde(default)]
    pub revision: u64,
    #[serde(default, rename = "block_ping_v4")]
    pub block_ping4: bool,
    #[serde(default, rename = "block_ping_v6")]
    pub block_ping6: bool,
    #[serde(default, rename = "default_deny_v4")]
    pub default_deny4: bool,
    #[serde(default, rename = "default_deny_v6")]
    pub default_deny6: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_port: String,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub omit_keep: Vec<String>,
    #[serde(default, deserialize_with = "super::deserialize_null_default")]
    pub rules: Vec<FirewallRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallHole {
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub stack: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallHostRule {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub adoptable: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stack: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallSnapshotParams {
    #[serde(default)]
    pub request_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallApplyParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub intent: FirewallIntent,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub listen_holes: Vec<FirewallHole>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallAdoptParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default, deserialize_with = "super::deserialize_null_default")]
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallInstallParams {
    #[serde(default)]
    pub request_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallResultParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub backend: String,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub supported: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_install_nftables: bool,
    #[serde(default)]
    pub outer_filter: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub outer_hint: String,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub outer_managers: Vec<String>,
    #[serde(default)]
    pub default_deny_blocked: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_deny_block_reason: String,
    #[serde(default, rename = "block_ping_v4")]
    pub block_ping4: bool,
    #[serde(default, rename = "block_ping_v6")]
    pub block_ping6: bool,
    #[serde(default, rename = "default_deny_v4")]
    pub default_deny4: bool,
    #[serde(default, rename = "default_deny_v6")]
    pub default_deny6: bool,
    #[serde(default)]
    pub has_stacks: bool,
    #[serde(default)]
    pub stack_v4: bool,
    #[serde(default)]
    pub stack_v6: bool,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub applied_rules: Vec<FirewallRule>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub keep_rules: Vec<FirewallRule>,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub host_rules: Vec<FirewallHostRule>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_port: String,
}
