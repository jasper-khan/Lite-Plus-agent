use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, TimeZone, Utc};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::protocol::v2::{
    normalize_protection_ip, PROTECTION_LOG_CADDY_JSON, PROTECTION_LOG_NGINX_COMBINED,
    PROTECTION_LOG_NGINX_JSON, PROTECTION_LOG_SSHD,
};

use super::parse_sshd::parse_sshd;
use super::path::normalize_path;

pub const MAX_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Skip,
    Invalid(String),
}

impl ParseError {
    pub fn is_skip(&self) -> bool {
        matches!(self, Self::Skip)
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Skip => write!(f, "skip"),
            Self::Invalid(s) => write!(f, "{s}"),
        }
    }
}

pub fn is_skip(err: &ParseError) -> bool {
    err.is_skip()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Record {
    pub time: DateTime<Utc>,
    pub ip: String,
    pub method: String,
    pub uri: String,
    pub path: String,
    pub host: String,
    pub status: i32,
    pub proto: String,
    pub transport: String,
    pub server_port: i32,
    pub peer_addr: String,
    pub dest_addr: String,
}

pub fn parse_line(format: &str, line: &str) -> Result<Record, ParseError> {
    parse_line_at(format, line, Utc::now())
}

pub fn parse_line_at(format: &str, line: &str, now: DateTime<Utc>) -> Result<Record, ParseError> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.is_empty() {
        return Err(ParseError::Invalid("empty line".to_string()));
    }
    if line.len() > MAX_LINE_BYTES {
        return Err(ParseError::Invalid("line too long".to_string()));
    }
    match format {
        PROTECTION_LOG_CADDY_JSON => parse_caddy_json(line),
        PROTECTION_LOG_NGINX_COMBINED => parse_nginx_combined(line),
        PROTECTION_LOG_NGINX_JSON => parse_nginx_json(line),
        PROTECTION_LOG_SSHD => parse_sshd(line, now),
        other => Err(ParseError::Invalid(format!(
            "unsupported log format {other:?}"
        ))),
    }
}

#[derive(Deserialize)]
struct CaddyRequest {
    #[serde(default)]
    remote_ip: String,
    #[serde(default)]
    client_ip: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    uri: String,
    #[serde(default)]
    proto: String,
    #[serde(default)]
    host: String,
}

#[derive(Deserialize)]
struct CaddyLogLine {
    #[serde(default)]
    ts: Option<Box<RawValue>>,
    #[serde(default)]
    status: Option<Box<RawValue>>,
    #[serde(default)]
    request: Option<CaddyRequest>,
}

fn parse_caddy_json(line: &str) -> Result<Record, ParseError> {
    let raw: CaddyLogLine =
        serde_json::from_str(line).map_err(|e| ParseError::Invalid(format!("caddy json: {e}")))?;
    let Some(req) = raw.request else {
        return Err(ParseError::Invalid(
            "caddy json missing request".to_string(),
        ));
    };
    let remote = req.remote_ip.trim();
    if remote.is_empty() {
        return Err(ParseError::Invalid(
            "caddy json missing remote_ip".to_string(),
        ));
    }
    let Some(mut ip) = normalize_protection_ip(remote) else {
        return Err(ParseError::Invalid(
            "caddy json invalid remote_ip".to_string(),
        ));
    };
    let mut peer_addr = String::new();
    if let Some(client_ip) = normalize_protection_ip(&req.client_ip) {
        peer_addr = ip;
        ip = client_ip;
    }
    let ts = parse_flexible_time(raw.ts.as_deref())
        .map_err(|e| ParseError::Invalid(format!("caddy json ts: {e}")))?;
    let status = parse_flexible_int(raw.status.as_deref()).unwrap_or(0);
    let path = normalize_path(&req.uri).map_err(ParseError::Invalid)?;
    let proto = req.proto.trim().to_string();
    let transport = transport_of_proto(&proto).to_string();
    Ok(Record {
        time: ts,
        ip,
        method: req.method.trim().to_string(),
        uri: req.uri,
        path,
        host: req.host.trim().to_string(),
        status,
        proto,
        transport,
        server_port: 0,
        peer_addr,
        dest_addr: String::new(),
    })
}

#[derive(Deserialize)]
struct NginxJsonLine {
    #[serde(default)]
    ts: Option<Box<RawValue>>,
    #[serde(default)]
    remote_addr: String,
    #[serde(default)]
    server_addr: String,
    #[serde(default)]
    server_port: Option<Box<RawValue>>,
    #[serde(default)]
    host: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    uri: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    status: Option<Box<RawValue>>,
    #[serde(default)]
    peer_addr: String,
}

fn parse_nginx_json(line: &str) -> Result<Record, ParseError> {
    let raw: NginxJsonLine =
        serde_json::from_str(line).map_err(|e| ParseError::Invalid(format!("nginx json: {e}")))?;
    let remote = raw.remote_addr.trim();
    if remote.is_empty() {
        return Err(ParseError::Invalid(
            "nginx json missing remote_addr".to_string(),
        ));
    }
    let Some(ip) = normalize_protection_ip(remote) else {
        return Err(ParseError::Invalid(
            "nginx json invalid remote_addr".to_string(),
        ));
    };
    let peer_raw = raw.peer_addr.trim();
    let peer_addr = if peer_raw.is_empty() {
        String::new()
    } else {
        match normalize_protection_ip(peer_raw) {
            Some(v) => v,
            None => {
                return Err(ParseError::Invalid(
                    "nginx json invalid peer_addr".to_string(),
                ))
            }
        }
    };
    let dest_raw = raw.server_addr.trim();
    let dest_addr = if dest_raw.is_empty() {
        String::new()
    } else {
        match normalize_protection_ip(dest_raw) {
            Some(v) => v,
            None => {
                return Err(ParseError::Invalid(
                    "nginx json invalid server_addr".to_string(),
                ))
            }
        }
    };
    let ts = parse_flexible_time(raw.ts.as_deref())
        .map_err(|e| ParseError::Invalid(format!("nginx json ts: {e}")))?;
    let status = parse_flexible_int(raw.status.as_deref())
        .map_err(|e| ParseError::Invalid(format!("nginx json status: {e}")))?;
    let server_port = parse_flexible_int(raw.server_port.as_deref())
        .map_err(|e| ParseError::Invalid(format!("nginx json server_port: {e}")))?;
    let path = normalize_path(&raw.uri).map_err(ParseError::Invalid)?;
    let proto = raw.protocol.trim().to_string();
    let transport = transport_of_proto(&proto).to_string();
    Ok(Record {
        time: ts,
        ip,
        method: raw.method.trim().to_string(),
        uri: raw.uri,
        path,
        host: raw.host.trim().to_string(),
        status,
        proto,
        transport,
        server_port,
        peer_addr,
        dest_addr,
    })
}

fn parse_nginx_combined(line: &str) -> Result<Record, ParseError> {
    let (ip, rest) = split_remote_addr(line)?;
    let Some(norm) = normalize_protection_ip(ip) else {
        return Err(ParseError::Invalid(
            "nginx combined invalid remote_addr".to_string(),
        ));
    };
    let (_, rest) = split_ident(rest)?;
    let (_, rest) = split_ident(rest)?;
    let (ts_raw, rest) = split_bracket(rest)?;
    let ts = DateTime::parse_from_str(ts_raw, "%d/%b/%Y:%H:%M:%S %z")
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| ParseError::Invalid(format!("nginx combined time: {e}")))?;
    let (req, rest) = split_quoted(rest)?;
    let (method, uri, proto) = split_request(&req);
    let (status_str, _) = split_ident(rest.trim())?;
    let status: i32 = status_str
        .parse()
        .map_err(|_| ParseError::Invalid("nginx combined status".to_string()))?;
    let path = normalize_path(&uri).map_err(ParseError::Invalid)?;
    let transport = transport_of_proto(&proto).to_string();
    Ok(Record {
        time: ts,
        ip: norm,
        method,
        uri,
        path,
        host: String::new(),
        status,
        proto,
        transport,
        server_port: 0,
        peer_addr: String::new(),
        dest_addr: String::new(),
    })
}

fn split_remote_addr(line: &str) -> Result<(&str, &str), ParseError> {
    let line = line.trim();
    if let Some(after_open) = line.strip_prefix('[') {
        let Some(end) = after_open.find(']') else {
            return Err(ParseError::Invalid("nginx combined ipv6".to_string()));
        };
        if end == 0 {
            return Err(ParseError::Invalid("nginx combined ipv6".to_string()));
        }
        return Ok((&after_open[..end], after_open[end + 1..].trim()));
    }
    let Some(sp) = line.find(' ') else {
        return Err(ParseError::Invalid("nginx combined remote_addr".to_string()));
    };
    if sp == 0 {
        return Err(ParseError::Invalid("nginx combined remote_addr".to_string()));
    }
    Ok((&line[..sp], line[sp + 1..].trim()))
}

pub(crate) fn split_ident(line: &str) -> Result<(&str, &str), ParseError> {
    let line = line.trim();
    if let Some(sp) = line.find(' ') {
        return Ok((&line[..sp], line[sp + 1..].trim()));
    }
    if line.is_empty() {
        return Err(ParseError::Invalid("nginx combined truncated".to_string()));
    }
    Ok((line, ""))
}

fn split_bracket(line: &str) -> Result<(&str, &str), ParseError> {
    let line = line.trim();
    let Some(after_open) = line.strip_prefix('[') else {
        return Err(ParseError::Invalid("nginx combined time".to_string()));
    };
    let Some(end) = after_open.find(']') else {
        return Err(ParseError::Invalid("nginx combined time".to_string()));
    };
    if end == 0 {
        return Err(ParseError::Invalid("nginx combined time".to_string()));
    }
    Ok((&after_open[..end], after_open[end + 1..].trim()))
}

fn split_quoted(line: &str) -> Result<(String, &str), ParseError> {
    let line = line.trim();
    let Some(rest) = line.strip_prefix('"') else {
        return Err(ParseError::Invalid("nginx combined request".to_string()));
    };
    let mut out = String::new();
    let mut esc = false;
    for (idx, ch) in rest.char_indices() {
        if esc {
            out.push(ch);
            esc = false;
            continue;
        }
        if ch == '\\' {
            esc = true;
            continue;
        }
        if ch == '"' {
            return Ok((out, rest[idx + 1..].trim()));
        }
        out.push(ch);
    }
    Err(ParseError::Invalid(
        "nginx combined request unterminated".to_string(),
    ))
}

fn split_request(req: &str) -> (String, String, String) {
    let mut parts = req.trim().splitn(3, ' ');
    let m = parts.next().unwrap_or("").to_string();
    let u = parts.next().unwrap_or("").to_string();
    let p = parts.next().unwrap_or("").to_string();
    (m, u, p)
}

fn parse_flexible_time(raw: Option<&RawValue>) -> Result<DateTime<Utc>, String> {
    let Some(raw) = raw else {
        return Err("missing".to_string());
    };
    let s = raw.get().trim();
    if s.is_empty() || s == "null" {
        return Err("missing".to_string());
    }
    if s.starts_with('"') {
        let text: String = serde_json::from_str(s).map_err(|e| e.to_string())?;
        let text = text.trim();
        if let Ok(unix) = text.parse::<f64>() {
            return unix_to_time(unix);
        }
        return DateTime::parse_from_rfc3339(text)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|e| e.to_string());
    }
    let unix: f64 = serde_json::from_str(s).map_err(|e| e.to_string())?;
    unix_to_time(unix)
}

fn unix_to_time(unix: f64) -> Result<DateTime<Utc>, String> {
    if !unix.is_finite() {
        return Err("invalid unix timestamp".to_string());
    }
    let sec = unix.trunc() as i64;
    let frac = ((unix - (sec as f64)) * 1e9).round() as i64;
    let (sec, nsec) = if frac < 0 {
        (sec - 1, (1_000_000_000 + frac) as u32)
    } else if frac >= 1_000_000_000 {
        (sec + 1, (frac - 1_000_000_000) as u32)
    } else {
        (sec, frac as u32)
    };
    Utc.timestamp_opt(sec, nsec)
        .single()
        .ok_or_else(|| "out of range timestamp".to_string())
}

fn parse_flexible_int(raw: Option<&RawValue>) -> Result<i32, String> {
    let Some(raw) = raw else {
        return Err("missing".to_string());
    };
    let s = raw.get().trim();
    if s.is_empty() || s == "null" {
        return Err("missing".to_string());
    }
    if s.starts_with('"') {
        let text: String = serde_json::from_str(s).map_err(|e| e.to_string())?;
        return text.trim().parse::<i32>().map_err(|e| e.to_string());
    }
    serde_json::from_str::<i32>(s).map_err(|e| e.to_string())
}

pub fn transport_of_proto(proto: &str) -> &'static str {
    let p = proto.trim().to_ascii_uppercase().replace('_', "/");
    if p.contains("HTTP/3") || p.starts_with("H3") {
        "udp"
    } else if p.contains("HTTP/2") || p.starts_with("H2") || p.contains("HTTP/1") {
        "tcp"
    } else {
        ""
    }
}

pub fn valid_ip(raw: &str) -> bool {
    raw.trim().parse::<IpAddr>().is_ok()
}
