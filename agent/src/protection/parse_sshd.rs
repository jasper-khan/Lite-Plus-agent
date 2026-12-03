use chrono::{DateTime, Datelike, Duration, Local, NaiveDateTime, TimeZone, Utc};

use crate::protocol::v2::{normalize_protection_ip, FIREWALL_PROTO_TCP};

use super::parse::{split_ident, ParseError, Record};

pub fn parse_sshd(line: &str, now: DateTime<Utc>) -> Result<Record, ParseError> {
    let (_, ident, msg, ts) = split_sshd_line(line, now)?;
    if !sshd_ident(&ident) {
        return Err(ParseError::Skip);
    }
    let Some((kind, user, ip)) = ssh_auth_failure(&msg) else {
        return Err(ParseError::Skip);
    };
    let Some(norm) = normalize_protection_ip(&ip) else {
        return Err(ParseError::Invalid("sshd invalid source ip".to_string()));
    };
    Ok(Record {
        time: ts,
        ip: norm,
        method: kind.to_string(),
        uri: String::new(),
        path: user,
        host: String::new(),
        status: 0,
        proto: String::new(),
        transport: FIREWALL_PROTO_TCP.to_string(),
        server_port: 0,
        peer_addr: String::new(),
        dest_addr: String::new(),
    })
}

fn split_sshd_line(
    line: &str,
    now: DateTime<Utc>,
) -> Result<(String, String, String, DateTime<Utc>), ParseError> {
    let mut line = line.trim();
    if line.starts_with('<') {
        if let Some(end) = line.find('>') {
            if end > 0 && end < 6 {
                line = line[end + 1..].trim();
            }
        }
    }
    let (ts, rest) = parse_sshd_timestamp(line, now).map_err(|_| ParseError::Skip)?;
    let (host, rest) = split_ident(&rest).map_err(|_| ParseError::Skip)?;
    let (ident_raw, rest) = split_ident(rest).map_err(|_| ParseError::Skip)?;
    let mut ident = ident_raw.strip_suffix(':').unwrap_or(ident_raw);
    if let Some(i) = ident.find('[') {
        if i > 0 {
            ident = &ident[..i];
        }
    }
    let mut msg = rest.trim();
    if let Some(stripped) = msg.strip_prefix(": ") {
        msg = stripped;
    } else if let Some(stripped) = msg.strip_prefix(':') {
        msg = stripped;
    }
    let msg = msg.trim();
    if msg.is_empty() {
        return Err(ParseError::Skip);
    }
    Ok((host.to_string(), ident.to_string(), msg.to_string(), ts))
}

fn parse_sshd_timestamp(line: &str, now: DateTime<Utc>) -> Result<(DateTime<Utc>, String), ()> {
    let line = line.trim();
    if line.is_empty() {
        return Err(());
    }
    if let Some((ts, rest)) = parse_sshd_iso_timestamp(line) {
        return Ok((ts, rest));
    }
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 4 {
        return Err(());
    }
    let now_local = now.with_timezone(&Local);
    let year = now_local.year();
    let candidate = format!("{year} {} {} {}", fields[0], fields[1], fields[2]);
    let naive = NaiveDateTime::parse_from_str(&candidate, "%Y %b %d %H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(&candidate, "%Y %b %e %H:%M:%S"))
        .map_err(|_| ())?;
    let mut dt = Local
        .from_local_datetime(&naive)
        .earliest()
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|| Utc.from_utc_datetime(&naive));
    if dt > now + Duration::hours(24) {
        let prev_candidate = format!("{} {} {} {}", year - 1, fields[0], fields[1], fields[2]);
        if let Ok(prev_naive) = NaiveDateTime::parse_from_str(&prev_candidate, "%Y %b %d %H:%M:%S")
            .or_else(|_| NaiveDateTime::parse_from_str(&prev_candidate, "%Y %b %e %H:%M:%S"))
        {
            dt = Local
                .from_local_datetime(&prev_naive)
                .earliest()
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|| Utc.from_utc_datetime(&prev_naive));
        }
    }
    Ok((dt, fields[3..].join(" ")))
}

fn parse_sshd_iso_timestamp(line: &str) -> Option<(DateTime<Utc>, String)> {
    let sp = line.find(' ')?;
    if sp == 0 {
        return None;
    }
    let raw = &line[..sp];
    if !raw.contains('T') {
        return None;
    }
    let dt = DateTime::parse_from_rfc3339(raw)
        .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%z"))
        .ok()?;
    Some((dt.with_timezone(&Utc), line[sp + 1..].trim().to_string()))
}

fn sshd_ident(ident: &str) -> bool {
    matches!(
        ident.trim().to_ascii_lowercase().as_str(),
        "ssh" | "sshd" | "sshd-session"
    )
}

fn ssh_auth_failure(msg: &str) -> Option<(&'static str, String, String)> {
    let lower = msg.to_ascii_lowercase();
    let kind = if lower.contains("failed password") {
        "password"
    } else if lower.contains("failed keyboard-interactive") {
        "keyboard-interactive"
    } else if lower.contains("maximum authentication attempts exceeded") {
        "max-attempts"
    } else {
        return None;
    };
    let user = ssh_auth_user(msg);
    let ip = ssh_auth_ip(msg);
    if ip.is_empty() {
        return None;
    }
    Some((kind, user, ip))
}

fn ssh_auth_user(msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    const INVALID: &str = "invalid user ";
    if let Some(i) = lower.find(INVALID) {
        return first_token(&msg[i + INVALID.len()..]);
    }
    const FOR_MARK: &str = " for ";
    if let Some(i) = lower.find(FOR_MARK) {
        let rest = msg[i + FOR_MARK.len()..].trim();
        let rest_lower = rest.to_ascii_lowercase();
        if rest_lower.starts_with(INVALID) {
            return first_token(&rest[INVALID.len()..]);
        }
        let tok = first_token(rest);
        if !tok.is_empty() && tok != "from" {
            return tok;
        }
    }
    String::new()
}

fn ssh_auth_ip(msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    if let Some(i) = lower.find(" rhost=") {
        return first_ip_token(&msg[i + " rhost=".len()..]);
    }
    if let Some(i) = lower.find(" from ") {
        return first_ip_token(&msg[i + " from ".len()..]);
    }
    String::new()
}

fn first_token(raw: &str) -> String {
    let raw = raw.trim();
    match raw.find(char::is_whitespace) {
        Some(i) => raw[..i].to_string(),
        None => raw.to_string(),
    }
}

fn first_ip_token(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    let end = raw
        .find(|c: char| c.is_whitespace() || c == ']')
        .unwrap_or(raw.len());
    raw[..end].trim_matches(',').to_string()
}
