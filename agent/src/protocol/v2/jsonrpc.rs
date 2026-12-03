use chrono::{DateTime, SecondsFormat, Utc};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{value::RawValue, Map, Value};

pub const VERSION: &str = "2.0";
pub const METHOD_AGENT_REPORT: &str = "agent.report";
pub const METHOD_AGENT_BASIC_INFO: &str = "agent.basicInfo";
pub const METHOD_AGENT_PING_RESULT: &str = "agent.pingResult";
pub const METHOD_AGENT_ROUTE_RESULT: &str = "agent.routeResult";
pub const METHOD_AGENT_TASK_RESULT: &str = "agent.taskResult";
pub const METHOD_AGENT_EXEC: &str = "agent.exec";
pub const METHOD_AGENT_MCP_EXEC: &str = "agent.mcp.exec";
pub const METHOD_AGENT_MCP_CANCEL: &str = "agent.mcp.cancel";
pub const METHOD_AGENT_MCP_RENEW: &str = "agent.mcp.renew";
pub const METHOD_AGENT_MCP_REVOKE: &str = "agent.mcp.revoke";
pub const METHOD_AGENT_MCP_FILE: &str = "agent.mcp.file";
pub const METHOD_AGENT_PING: &str = "agent.ping";
pub const METHOD_AGENT_ROUTE: &str = "agent.route";
pub const METHOD_AGENT_MESSAGE: &str = "agent.message";
pub const METHOD_AGENT_EVENT: &str = "agent.event";
pub const METHOD_AGENT_REMOTE: &str = "agent.remote.request";
pub const METHOD_AGENT_CONFIG: &str = "agent.config";
pub const METHOD_AGENT_CONFIG_RESULT: &str = "agent.configResult";
pub const METHOD_AGENT_PULL: &str = "agent.pull";
pub const METHOD_NODEMGT_CONTROL: &str = "nodemgt.control";
pub const METHOD_NODEMGT_PROBE: &str = "nodemgt.probe";
pub const METHOD_NODEMGT_CONTROL_RESULT: &str = "nodemgt.controlResult";
pub const METHOD_NODEMGT_USAGE: &str = "nodemgt.usage";
pub const METHOD_NODEMGT_PRESENCE: &str = "nodemgt.presence";
pub const METHOD_AGENT_FIREWALL_SNAPSHOT: &str = "agent.firewall.snapshot";
pub const METHOD_AGENT_FIREWALL_APPLY: &str = "agent.firewall.apply";
pub const METHOD_AGENT_FIREWALL_ADOPT: &str = "agent.firewall.adopt";
pub const METHOD_AGENT_FIREWALL_INSTALL: &str = "agent.firewall.install";
pub const METHOD_AGENT_FIREWALL_RESULT: &str = "agent.firewall.result";

pub const CAPABILITY_MCP_FULL: &str = "mcp_full";
pub const MCP_FULL_VERSION: i32 = 1;
pub const CAPABILITY_FIREWALL: &str = "firewall";
pub const FIREWALL_VERSION: i32 = 1;

pub const TASK_RESULT_STATUS_FINISHED: &str = "finished";
pub const TASK_RESULT_STATUS_INTERRUPTED: &str = "interrupted";

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    #[serde(default)]
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RPCError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RPCError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventResult {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(
        default,
        deserialize_with = "super::deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConfigParams {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_rotate: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_rotate_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_rotate_timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_nics: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_nics: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_mountpoints: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_include_cache: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_gpu: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigResultParams {
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicInfoParams {
    #[serde(default, deserialize_with = "super::deserialize_null_default")]
    pub info: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_state: Option<ConfigParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_result: Option<ConfigResultParams>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteHop {
    pub ttl: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub latency_ms: f64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub timeout: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteParams {
    #[serde(default)]
    pub task_id: u64,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub ip_version: i32,
    #[serde(default)]
    pub max_hops: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteRequestParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub ticket: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MCPExecParams {
    #[serde(default)]
    pub task_id: String,
    #[serde(default)]
    pub lease_id: String,
    #[serde(default)]
    pub operation_id: String,
    #[serde(default)]
    pub agent_uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default)]
    pub command: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation_deadline: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub execution_lease_deadline: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_digest: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MCPCancelParams {
    #[serde(default)]
    pub operation_id: String,
    #[serde(default)]
    pub lease_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MCPRenewParams {
    #[serde(default)]
    pub lease_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub execution_lease_deadline: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MCPRevokeParams {
    #[serde(default)]
    pub lease_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MCPFileParams {
    #[serde(default)]
    pub task_id: String,
    #[serde(default)]
    pub lease_id: String,
    #[serde(default)]
    pub operation_id: String,
    #[serde(default)]
    pub request: Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation_deadline: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub execution_lease_deadline: String,
}

#[derive(Serialize)]
struct RawRequest<'a, T: Serialize> {
    jsonrpc: &'a str,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<Value>,
}

#[derive(Serialize)]
struct ReportParams<'a> {
    report: &'a RawValue,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ack_event_ids: Vec<String>,
}

pub fn format_rfc3339_nano(dt: DateTime<Utc>) -> String {
    let s = dt.to_rfc3339_opts(SecondsFormat::Nanos, true);
    if let Some((prefix, rest)) = s.split_once('.') {
        if let Some(frac) = rest.strip_suffix('Z') {
            let trimmed = frac.trim_end_matches('0');
            if trimmed.is_empty() {
                return format!("{prefix}Z");
            }
            return format!("{prefix}.{trimmed}Z");
        }
    }
    s
}

pub fn new_notification<T: Serialize>(method: &str, params: T) -> Vec<u8> {
    let req = RawRequest {
        jsonrpc: VERSION,
        method,
        params: Some(params),
        id: None,
    };
    serde_json::to_vec(&req).unwrap_or_default()
}

pub fn new_request<T: Serialize>(id: impl Into<Value>, method: &str, params: T) -> Vec<u8> {
    let req = RawRequest {
        jsonrpc: VERSION,
        method,
        params: Some(params),
        id: Some(id.into()),
    };
    serde_json::to_vec(&req).unwrap_or_default()
}

pub fn build_report_payload(report: &[u8]) -> Vec<u8> {
    let raw = match std::str::from_utf8(report)
        .ok()
        .and_then(|s| RawValue::from_string(s.to_string()).ok())
    {
        Some(r) => r,
        None => RawValue::from_string("{}".to_string()).unwrap(),
    };
    new_notification(
        METHOD_AGENT_REPORT,
        ReportParams {
            report: &raw,
            ack_event_ids: Vec::new(),
        },
    )
}

pub fn build_report_request(
    id: impl Into<Value>,
    report: &[u8],
    ack_event_ids: Vec<String>,
) -> Vec<u8> {
    let raw = match std::str::from_utf8(report)
        .ok()
        .and_then(|s| RawValue::from_string(s.to_string()).ok())
    {
        Some(r) => r,
        None => RawValue::from_string("{}".to_string()).unwrap(),
    };
    new_request(
        id,
        METHOD_AGENT_REPORT,
        ReportParams {
            report: &raw,
            ack_event_ids,
        },
    )
}

pub fn build_basic_info_payload(
    info: Map<String, Value>,
    config_state: ConfigParams,
    config_result: Option<ConfigResultParams>,
    platform: &str,
) -> Vec<u8> {
    new_notification(
        METHOD_AGENT_BASIC_INFO,
        BasicInfoParams {
            info,
            config_state: Some(config_state),
            config_result,
            platform: platform.to_string(),
        },
    )
}

/// Splits a probe value into the legacy integer millisecond field and precise float field.
/// Negative, NaN, and Inf values are encoded as -1 on both fields.
pub fn ping_result_wire_values(value: f64) -> (i64, f64) {
    if value < 0.0 || value.is_nan() || value.is_infinite() {
        return (-1, -1.0);
    }
    (value.round() as i64, value)
}

pub fn build_ping_result_payload(
    task_id: u64,
    ping_type: &str,
    value: f64,
    finished_at: DateTime<Utc>,
) -> Request {
    let (whole, precise) = ping_result_wire_values(value);
    let mut params = Map::new();
    params.insert("task_id".to_string(), Value::from(task_id));
    params.insert("ping_type".to_string(), Value::from(ping_type));
    params.insert("value".to_string(), Value::from(whole));
    params.insert("value_ms".to_string(), Value::from(precise));
    params.insert(
        "finished_at".to_string(),
        Value::from(format_rfc3339_nano(finished_at)),
    );
    Request {
        jsonrpc: VERSION.to_string(),
        method: METHOD_AGENT_PING_RESULT.to_string(),
        params: Some(Value::Object(params)),
        id: None,
    }
}

pub fn build_task_result_payload(
    task_id: &str,
    result: &str,
    exit_code: i32,
    finished_at: DateTime<Utc>,
    status: &str,
) -> Request {
    let mut params = Map::new();
    params.insert("task_id".to_string(), Value::from(task_id));
    params.insert("result".to_string(), Value::from(result));
    params.insert("exit_code".to_string(), Value::from(exit_code));
    params.insert(
        "finished_at".to_string(),
        Value::from(format_rfc3339_nano(finished_at)),
    );
    if !status.is_empty() {
        params.insert("status".to_string(), Value::from(status));
    }
    Request {
        jsonrpc: VERSION.to_string(),
        method: METHOD_AGENT_TASK_RESULT.to_string(),
        params: Some(Value::Object(params)),
        id: None,
    }
}

pub fn build_route_result_payload(
    task: &RouteParams,
    hops: &[RouteHop],
    probe_error: &str,
    finished_at: DateTime<Utc>,
    resolved_target: &str,
    target_reached: bool,
) -> Request {
    let mut params = Map::new();
    params.insert("task_id".to_string(), Value::from(task.task_id));
    params.insert("protocol".to_string(), Value::from(task.protocol.as_str()));
    params.insert("target".to_string(), Value::from(task.target.as_str()));
    params.insert("ip_version".to_string(), Value::from(task.ip_version));
    params.insert(
        "hops".to_string(),
        serde_json::to_value(hops).unwrap_or(Value::Null),
    );
    params.insert("error".to_string(), Value::from(probe_error));
    params.insert(
        "finished_at".to_string(),
        Value::from(format_rfc3339_nano(finished_at)),
    );
    if !resolved_target.trim().is_empty() {
        params.insert("resolved_target_ip".to_string(), Value::from(resolved_target));
    }
    if target_reached {
        params.insert("target_reached".to_string(), Value::from(true));
    }
    Request {
        jsonrpc: VERSION.to_string(),
        method: METHOD_AGENT_ROUTE_RESULT.to_string(),
        params: Some(Value::Object(params)),
        id: None,
    }
}

pub fn bind_params<T: DeserializeOwned>(raw: &Value) -> Result<T, serde_json::Error> {
    serde_json::from_value(raw.clone())
}

pub fn bind_result<T: DeserializeOwned>(raw: &Value) -> Result<T, serde_json::Error> {
    bind_params(raw)
}
